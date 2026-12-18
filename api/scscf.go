package api

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"vectorcore-ims/internal/config"
	"vectorcore-ims/internal/cx"
	"vectorcore-ims/internal/diameter"
	"vectorcore-ims/internal/logs"
	"vectorcore-ims/internal/mgmt"
	"vectorcore-ims/internal/transport"
	"vectorcore-ims/roles/scscf"
)

// SCSCFStatus is the S-CSCF's state. Counters are totals since start.
type SCSCFStatus struct {
	Role      string      `json:"role" enum:"scscf"`
	Version   string      `json:"version"`
	BuildDate string      `json:"build_date"`
	StartedAt time.Time   `json:"started_at"`
	SIPListen string      `json:"sip_listen"`
	Name      string      `json:"name" doc:"Our SIP URI, the Server-Name on Cx."`
	SIP       SIPCounters `json:"sip"`

	Subscribers   int `json:"subscribers" doc:"Private identities registered or being authenticated."`
	Registered    int `json:"registered" doc:"Public identities registered."`
	Subscriptions int `json:"subscriptions" doc:"Reg event subscriptions held."`
	Unregistered  int `json:"unregistered" doc:"Unregistered users whose profile is held, for their terminating unregistered services (registration.unregistered_keep)."`

	Registers        uint64 `json:"registers" doc:"REGISTER requests handled."`
	Challenges       uint64 `json:"challenges" doc:"401 responses sent."`
	AuthFailed       uint64 `json:"auth_failed" doc:"Challenge responses that did not match."`
	Rejected         uint64 `json:"rejected" doc:"Other requests answered with an error."`
	ThirdParty       uint64 `json:"third_party" doc:"Third-party REGISTER requests sent to application servers."`
	ThirdPartyFailed uint64 `json:"third_party_failed" doc:"Third-party REGISTER requests with no answer or a failure response."`
	ASForwarded      uint64 `json:"as_forwarded" doc:"Requests sent to application servers by initial filter criteria."`
	ASFailed         uint64 `json:"as_failed" doc:"Requests to application servers that got no answer in time, or a 408 or 5xx before any provisional response."`
	Subscribes       uint64 `json:"subscribes" doc:"Reg event SUBSCRIBE requests received."`
	Notifies         uint64 `json:"notifies" doc:"Reg event NOTIFY requests sent."`
	NotifyFailed     uint64 `json:"notify_failed" doc:"Reg event NOTIFY requests with no answer or a failure response."`
	Deregistered     uint64 `json:"deregistered" doc:"Registrations ended by the network: by the HSS (RTR) or through this API."`
	ProfileUpdates   uint64 `json:"profile_updates" doc:"User profiles replaced by the HSS (PPR)."`
	UnregProfiles    uint64 `json:"unregistered_profiles" doc:"Profiles fetched for unregistered users (SAR UNREGISTERED_USER)."`
	FromAS           uint64 `json:"from_as" doc:"Requests an application server started for a user (Route with orig)."`
	Restorations     uint64 `json:"restorations" doc:"P-CSCF restorations started (TS 23.380)."`
	Restored         uint64 `json:"restored" doc:"Registrations restored from the HSS after a restart (S-CSCF restoration, TS 23.380)."`
	Released         uint64 `json:"sessions_released" doc:"Sessions released by the S-CSCF (TS 24.229 5.4.5.1.2)."`
	Dialogs          int    `json:"dialogs" doc:"INVITE dialogs held: one per pass through us, so a call through an application server can count more than once."`
	Calls            int    `json:"calls" doc:"Answered calls, as GET /calls lists them."`
	Restoration      string `json:"restoration" doc:"P-CSCF restoration method: none, hss or pcrf."`
	AdminDeregister  bool   `json:"admin_deregister" doc:"Whether this API may deregister users (registration.admin_deregister)."`

	Cx       SCSCFCx        `json:"cx"`
	Diameter []DiameterPeer `json:"diameter" nullable:"false"`
}

// SCSCFCx is the Cx interface to the HSS.
type SCSCFCx struct {
	MARs     uint64 `json:"mars"`
	SARs     uint64 `json:"sars"`
	NoAnswer uint64 `json:"no_answer"`
	RTRs     uint64 `json:"rtrs" doc:"Registration-Termination-Requests received from the HSS."`
	PPRs     uint64 `json:"pprs" doc:"Push-Profile-Requests received from the HSS."`
}

// SCSCFUser is one registered public identity.
type SCSCFUser struct {
	Private    string         `json:"private" doc:"Private user identity."`
	Public     string         `json:"public" doc:"Registered public user identity."`
	Associated []string       `json:"associated" nullable:"false" doc:"P-Associated-URI entries, the default first."`
	UserAgent  string         `json:"user_agent" doc:"User-Agent of the last REGISTER."`
	Contacts   []SCSCFContact `json:"contacts" nullable:"false"`
	Servers    []SCSCFServer  `json:"servers" nullable:"false" doc:"Application servers of the initial filter criteria, by priority."`
	Watches    int            `json:"watches" doc:"Reg event subscriptions held for this user."`
}

// SCSCFContact is one bound contact address.
type SCSCFContact struct {
	URI     string    `json:"uri"`
	PCSCF   string    `json:"pcscf" doc:"First Path entry: the P-CSCF the phone uses."`
	Expires time.Time `json:"expires"`
}

// SCSCFServer is the application server of one initial filter criterion.
type SCSCFServer struct {
	Priority          int    `json:"priority"`
	Name              string `json:"name"`
	SessionTerminated bool   `json:"session_terminated" doc:"DefaultHandling is SESSION_TERMINATED."`
	Unregistered      bool   `json:"unregistered" doc:"The filter also applies when the user is not registered."`
}

func (p SCSCF) users() []SCSCFUser {
	out := []SCSCFUser{}
	if p.Core == nil {
		return out
	}
	for _, u := range p.Core.Users() {
		x := SCSCFUser{Private: u.Private, Public: u.Public, Associated: append([]string{}, u.Associated...),
			UserAgent: u.UserAgent, Contacts: []SCSCFContact{}, Servers: []SCSCFServer{}, Watches: u.Watches}
		for _, c := range u.Contacts {
			x.Contacts = append(x.Contacts, SCSCFContact{c.URI, c.PCSCF, c.Expires})
		}
		for _, sv := range u.Servers {
			x.Servers = append(x.Servers, SCSCFServer{sv.Priority, sv.Name, sv.SessionTerminated, sv.Unregistered})
		}
		out = append(out, x)
	}
	return out
}

// SCSCF serves the S-CSCF's data. SIP, Core, Cx and Diameter may be nil when
// only the API description is needed.
type SCSCF struct {
	Version, BuildDate string
	StartedAt          time.Time
	SIP                *transport.Server
	Core               *scscf.SCSCF
	Cx                 *cx.Client
	Diameter           *diameter.Pool
	Logs               *logs.Ring      // nil: no records shown
	Settings           *config.Manager // nil: GET and PUT /settings answer 503
}

func (p SCSCF) status() SCSCFStatus {
	s := SCSCFStatus{Role: "scscf", Version: p.Version, BuildDate: p.BuildDate, StartedAt: p.StartedAt, Diameter: []DiameterPeer{}}
	if p.SIP != nil {
		c := &p.SIP.Counters
		s.SIPListen = p.SIP.Addr().String()
		s.SIP = SIPCounters{c.UDPMessages.Load(), c.TCPMessages.Load(), c.ParseErrors.Load(), c.TCPRefused.Load(), c.TCPOpen.Load()}
	}
	if p.Core != nil {
		c := &p.Core.Counters
		s.Name = p.Core.Settings().Name
		s.Subscribers, s.Registered = p.Core.Counts()
		s.Registers, s.Challenges, s.AuthFailed, s.Rejected = c.Registers.Load(), c.Challenges.Load(), c.AuthFailed.Load(), c.Rejected.Load()
		s.ThirdParty, s.ThirdPartyFailed = c.ThirdParty.Load(), c.ThirdPartyFailed.Load()
		s.ASForwarded, s.ASFailed = c.ASForwarded.Load(), c.ASFailed.Load()
		s.Subscriptions = p.Core.Subscriptions()
		s.Unregistered = len(p.Core.UnregisteredUsers())
		s.Subscribes, s.Notifies, s.NotifyFailed = c.Subscribes.Load(), c.Notifies.Load(), c.NotifyFailed.Load()
		s.Deregistered, s.ProfileUpdates = c.Deregistered.Load(), c.ProfileUpdates.Load()
		s.UnregProfiles, s.FromAS = c.UnregisteredProfiles.Load(), c.FromAS.Load()
		s.AdminDeregister = p.Core.Settings().AdminDeregister
		s.Restored = c.Restored.Load()
		s.Restorations, s.Restoration = c.Restorations.Load(), p.Core.Settings().Restoration.Method
		s.Released, s.Dialogs, s.Calls = c.Released.Load(), p.Core.Dialogs(), len(p.Core.Calls())
	}
	if p.Cx != nil {
		s.Cx = SCSCFCx{p.Cx.MARs.Load(), p.Cx.SARs.Load(), p.Cx.NoAnswer.Load(), p.Cx.RTRs.Load(), p.Cx.PPRs.Load()}
	}
	if p.Diameter != nil {
		for _, d := range p.Diameter.Status() {
			s.Diameter = append(s.Diameter, DiameterPeer{d.Name, d.Transport, d.State, d.RemoteFQDN})
		}
	}
	return s
}

// SCSCFCall is one answered call of one served user. A call between two of
// our users is two calls: the caller's and the callee's.
type SCSCFCall struct {
	ID        string    `json:"id"`
	CallIDs   []string  `json:"call_ids" nullable:"false" doc:"SIP Call-IDs, first pass first; more than one when an application server started a new dialog (B2BUA)."`
	Direction string    `json:"direction" enum:"outgoing,incoming" doc:"Seen from the user: outgoing is an originating session."`
	User      string    `json:"user" doc:"The served user."`
	Far       string    `json:"far" doc:"The other side. Empty if withheld or not known."`
	Withheld  bool      `json:"withheld" doc:"The caller asked for privacy."`
	Started   time.Time `json:"started" doc:"When the INVITE came."`
	Answered  time.Time `json:"answered"`
}

func (p SCSCF) calls() []SCSCFCall {
	out := []SCSCFCall{}
	if p.Core == nil {
		return out
	}
	for _, x := range p.Core.Calls() {
		d := "incoming"
		if x.Outgoing {
			d = "outgoing"
		}
		out = append(out, SCSCFCall{x.ID, x.CallIDs, d, x.User, x.Far, x.Withheld, x.Started, x.Answered})
	}
	return out
}

// Register adds the routes.
func (p SCSCF) Register(a huma.API) {
	registerSettings(a, p.Settings)
	huma.Get(a, mgmt.BasePath+"/health", func(context.Context, *struct{}) (*struct{ Body Health }, error) {
		return &struct{ Body Health }{Health{"ok"}}, nil
	})
	huma.Get(a, mgmt.BasePath+"/status", func(context.Context, *struct{}) (*struct{ Body SCSCFStatus }, error) {
		return &struct{ Body SCSCFStatus }{p.status()}, nil
	})
	huma.Get(a, mgmt.BasePath+"/logs", func(context.Context, *struct{}) (*struct{ Body []LogLine }, error) {
		return &struct{ Body []LogLine }{logLines(p.Logs)}, nil
	}, func(o *huma.Operation) { o.Description = "The most recent log records, oldest first." })
	huma.Get(a, mgmt.BasePath+"/calls", func(context.Context, *struct{}) (*struct{ Body []SCSCFCall }, error) {
		return &struct{ Body []SCSCFCall }{p.calls()}, nil
	}, func(o *huma.Operation) {
		o.Description = "Answered calls, oldest first; calls still being set up are not listed."
	})
	huma.Get(a, mgmt.BasePath+"/registrations", func(context.Context, *struct{}) (*struct{ Body []SCSCFUser }, error) {
		return &struct{ Body []SCSCFUser }{p.users()}, nil
	}, func(o *huma.Operation) { o.Description = "Registered public user identities." })
	huma.Delete(a, mgmt.BasePath+"/registrations", func(_ context.Context, in *DeregisterInput) (*struct{}, error) {
		if p.Core == nil {
			return nil, huma.Error503ServiceUnavailable("not running")
		}
		switch err := p.Core.Deregister(in.Public, !in.Reject); {
		case errors.Is(err, scscf.ErrNotAllowed):
			return nil, huma.Error403Forbidden(err.Error())
		case errors.Is(err, scscf.ErrNotRegistered):
			return nil, huma.Error404NotFound(err.Error())
		case err != nil:
			return nil, err
		}
		return nil, nil
	}, func(o *huma.Operation) {
		o.Description = "Deregisters a public user identity and its implicit set (TS 24.229 §5.4.1.5): the phone and " +
			"P-CSCF get a reg event NOTIFY, application servers a third-party REGISTER, the HSS an SAR " +
			"ADMINISTRATIVE_DEREGISTRATION. Only when registration.admin_deregister is true."
		o.DefaultStatus = 204
	})
}

// DeregisterInput names the identity to deregister.
type DeregisterInput struct {
	Public string `query:"public" required:"true" doc:"A public user identity of the registration, e.g. sip:+15550100@ims.example.net."`
	Reject bool   `query:"reject" doc:"true: the phone is told not to register again (event rejected); false: it may (event deactivated)."`
}

// Metrics writes Prometheus text.
func (p SCSCF) Metrics(w io.Writer) {
	s := p.status()
	one := func(name, kind, help, labels string, v any) {
		fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s %s\n%s%s %v\n", name, help, name, kind, name, labels, v)
	}
	one("scscf_build_info", "gauge", "Build information.", fmt.Sprintf("{version=%q}", s.Version), 1)
	fmt.Fprintf(w, "# HELP scscf_sip_messages_total SIP messages parsed.\n# TYPE scscf_sip_messages_total counter\n")
	fmt.Fprintf(w, "scscf_sip_messages_total{network=\"udp\"} %d\nscscf_sip_messages_total{network=\"tcp\"} %d\n", s.SIP.UDPMessages, s.SIP.TCPMessages)
	one("scscf_sip_parse_errors_total", "counter", "SIP messages refused.", "", s.SIP.ParseErrors)
	one("scscf_subscribers", "gauge", "Private identities registered or being authenticated.", "", s.Subscribers)
	one("scscf_registered", "gauge", "Public identities registered.", "", s.Registered)
	one("scscf_registers_total", "counter", "REGISTER requests handled.", "", s.Registers)
	one("scscf_challenges_total", "counter", "401 responses sent.", "", s.Challenges)
	one("scscf_auth_failed_total", "counter", "Challenge responses that did not match.", "", s.AuthFailed)
	one("scscf_rejected_total", "counter", "Other requests answered with an error.", "", s.Rejected)
	one("scscf_subscriptions", "gauge", "Reg event subscriptions held.", "", s.Subscriptions)
	one("scscf_subscribes_total", "counter", "Reg event SUBSCRIBE requests received.", "", s.Subscribes)
	one("scscf_notifies_total", "counter", "Reg event NOTIFY requests sent.", "", s.Notifies)
	one("scscf_notify_failed_total", "counter", "Reg event NOTIFY requests with no answer or a failure response.", "", s.NotifyFailed)
	one("scscf_third_party_total", "counter", "Third-party REGISTER requests sent to application servers.", "", s.ThirdParty)
	one("scscf_third_party_failed_total", "counter", "Third-party REGISTER requests with no answer or a failure response.", "", s.ThirdPartyFailed)
	one("scscf_as_forwarded_total", "counter", "Requests sent to application servers by initial filter criteria.", "", s.ASForwarded)
	one("scscf_as_failed_total", "counter", "Requests to application servers that got no answer in time, or a 408 or 5xx before any provisional response.", "", s.ASFailed)
	one("scscf_cx_mar_total", "counter", "Multimedia-Auth-Requests sent.", "", s.Cx.MARs)
	one("scscf_cx_sar_total", "counter", "Server-Assignment-Requests sent.", "", s.Cx.SARs)
	one("scscf_deregistered_total", "counter", "Registrations ended by the network (RTR or the API).", "", s.Deregistered)
	one("scscf_profile_updates_total", "counter", "User profiles replaced by the HSS (PPR).", "", s.ProfileUpdates)
	one("scscf_unregistered_users", "gauge", "Unregistered users whose profile is held.", "", s.Unregistered)
	one("scscf_unregistered_profiles_total", "counter", "Profiles fetched for unregistered users (SAR UNREGISTERED_USER).", "", s.UnregProfiles)
	one("scscf_from_as_total", "counter", "Requests an application server started for a user (Route with orig).", "", s.FromAS)
	one("scscf_sessions_released_total", "counter", "Sessions released by the S-CSCF.", "", s.Released)
	one("scscf_dialogs", "gauge", "INVITE dialogs held.", "", uint64(s.Dialogs))
	one("scscf_calls", "gauge", "Answered calls, as GET /calls lists them.", "", uint64(s.Calls))
	one("scscf_restorations_total", "counter", "P-CSCF restorations started.", "", s.Restorations)
	one("scscf_restored_total", "counter", "Registrations restored from the HSS after a restart.", "", s.Restored)
	one("scscf_cx_rtr_total", "counter", "Registration-Termination-Requests received.", "", s.Cx.RTRs)
	one("scscf_cx_ppr_total", "counter", "Push-Profile-Requests received.", "", s.Cx.PPRs)
	one("scscf_cx_no_answer_total", "counter", "Cx requests without an answer.", "", s.Cx.NoAnswer)
	if len(s.Diameter) > 0 {
		fmt.Fprintf(w, "# HELP scscf_diameter_peer_open Whether the connection is open.\n# TYPE scscf_diameter_peer_open gauge\n")
		for _, d := range s.Diameter {
			open := 0
			if d.State == diameter.StateOpen.String() {
				open = 1
			}
			fmt.Fprintf(w, "scscf_diameter_peer_open{peer=%q} %d\n", d.Name, open)
		}
	}
}
