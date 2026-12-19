package api

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"vectorcore-ims/internal/config"
	"vectorcore-ims/internal/logs"
	"vectorcore-ims/internal/mgmt"
	"vectorcore-ims/internal/rtpengine"
	"vectorcore-ims/internal/transport"
	"vectorcore-ims/roles/ibcf"
)

// IBCFStatus is the IBCF's state. Counters are totals since start.
type IBCFStatus struct {
	Role          string      `json:"role" enum:"ibcf"`
	Version       string      `json:"version"`
	BuildDate     string      `json:"build_date"`
	StartedAt     time.Time   `json:"started_at"`
	SIPListen     string      `json:"sip_listen" doc:"Our address toward our network (inside)."`
	OutsideListen string      `json:"outside_listen" doc:"Our address toward the peers."`
	Inside        SIPCounters `json:"sip" doc:"The inside interface's counters."`
	Outside       SIPCounters `json:"outside"`

	Requests uint64 `json:"requests" doc:"Requests outside a dialog, both sides."`
	Refused  uint64 `json:"refused" doc:"Requests answered here with an error."`
	Calls    int    `json:"calls" doc:"Calls in progress."`

	Peers     []IBCFPeer      `json:"peers" nullable:"false"`
	ICSCF     []IBCFTarget    `json:"icscf" nullable:"false" doc:"Where calls from peers go, in order."`
	ECSCF     []IBCFTarget    `json:"ecscf" nullable:"false" doc:"Where emergency calls from peers allowed them go, in order."`
	RTPEngine RTPEngineStatus `json:"rtpengine"`
}

// IBCFPeer is one interconnected network and its counters.
type IBCFPeer struct {
	Name          string     `json:"name"`
	URI           string     `json:"uri" doc:"Where requests to the peer go."`
	Addresses     []string   `json:"addresses" nullable:"false" doc:"Requests from these are the peer's."`
	Trusted       bool       `json:"trusted" doc:"Inside our trust domain: no boundary screening."`
	Emergency     bool       `json:"emergency" doc:"May send emergency calls."`
	Refer         bool       `json:"refer" doc:"REFER may cross to and from the peer."`
	Subscribe     bool       `json:"subscribe" doc:"SUBSCRIBE may cross to and from the peer."`
	Auth          bool       `json:"auth" doc:"Answers the peer's digest challenges."`
	In            uint64     `json:"in" doc:"Calls and requests from the peer."`
	Out           uint64     `json:"out" doc:"Calls and requests to the peer."`
	Active        uint64     `json:"active" doc:"In progress."`
	Refused       uint64     `json:"refused" doc:"Requests from the peer refused here."`
	LastRefusal   string     `json:"last_refusal,omitempty"`
	LastRefusalAt *time.Time `json:"last_refusal_at,omitempty"`
	// Registration is set for a peer we register with.
	Registration *IBCFRegistration `json:"registration,omitempty"`
}

// IBCFRegistration is our registration with a peer (RFC 3261 §10.2).
type IBCFRegistration struct {
	AOR     string     `json:"aor"`
	State   string     `json:"state" enum:"registering,registered,failed,unregistered"`
	Valid   bool       `json:"valid" doc:"A binding is in place: calls to the peer are sent."`
	Until   *time.Time `json:"until,omitempty" doc:"When the binding expires."`
	Code    int        `json:"code,omitempty" doc:"The last final response; absent for none or no response."`
	Reason  string     `json:"reason,omitempty" doc:"Why the last attempt failed."`
	Changed time.Time  `json:"changed" doc:"When the state last changed."`
}

// IBCFTarget is one entry of an inbound pool.
type IBCFTarget struct {
	URI           string     `json:"uri"`
	Tried         uint64     `json:"tried"`
	Answered      uint64     `json:"answered" doc:"2xx responses."`
	Rejected      uint64     `json:"rejected" doc:"Other final responses, passed back to the peer."`
	Failed        uint64     `json:"failed" doc:"Times given up: no response in time, transport error, 408, 500, 503 or 504."`
	LastFailure   string     `json:"last_failure,omitempty"`
	LastFailureAt *time.Time `json:"last_failure_at,omitempty"`
}

// IBCFCall is one call in progress.
type IBCFCall struct {
	ID       string     `json:"id" doc:"Names the call for DELETE /calls."`
	Peer     string     `json:"peer"`
	FromPeer bool       `json:"from_peer" doc:"true: from the peer into our network."`
	From     string     `json:"from" doc:"From of the first request, as received."`
	To       string     `json:"to"`
	CallID   string     `json:"call_id" doc:"As received."`
	Started  time.Time  `json:"started"`
	Answered *time.Time `json:"answered,omitempty"`
}

// IBCF serves the IBCF's data. The pointers may be nil when only the API
// description is needed.
type IBCF struct {
	Version, BuildDate string
	StartedAt          time.Time
	Inside, Outside    *transport.Server
	Core               *ibcf.IBCF
	Relay              *rtpengine.Client // nil when rtpengine is off
	Logs               *logs.Ring        // nil: no records shown
	Settings           *config.Manager   // nil: GET and PUT /settings answer 503
}

func sipCounters(s *transport.Server) SIPCounters {
	c := &s.Counters
	return SIPCounters{c.UDPMessages.Load(), c.TCPMessages.Load(), c.ParseErrors.Load(), c.TCPRefused.Load(), c.TCPOpen.Load()}
}

func when(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

func relayStatus(rc *rtpengine.Client) RTPEngineStatus {
	s := RTPEngineStatus{Servers: []RTPEngineServer{}}
	if rc == nil {
		return s
	}
	c := &rc.Counters
	s.Enabled, s.Calls = true, rc.Open()
	s.Commands, s.Failed, s.DeleteFailed = c.Commands.Load(), c.Failed.Load(), c.DeleteFailed.Load()
	for _, v := range rc.Status() {
		codecs := []RTPEngineCodec{}
		for _, x := range v.Codecs {
			codecs = append(codecs, RTPEngineCodec{x.Name, x.State})
		}
		s.Servers = append(s.Servers, RTPEngineServer{v.Addr.String(), v.State, codecs})
	}
	return s
}

func (p IBCF) status() IBCFStatus {
	s := IBCFStatus{Role: "ibcf", Version: p.Version, BuildDate: p.BuildDate, StartedAt: p.StartedAt,
		Peers: []IBCFPeer{}, ICSCF: []IBCFTarget{}, ECSCF: []IBCFTarget{}}
	if p.Inside != nil {
		s.SIPListen, s.Inside = p.Inside.Addr().String(), sipCounters(p.Inside)
	}
	if p.Outside != nil {
		s.OutsideListen, s.Outside = p.Outside.Addr().String(), sipCounters(p.Outside)
	}
	s.RTPEngine = relayStatus(p.Relay)
	if p.Core == nil {
		return s
	}
	s.Requests, s.Refused = p.Core.Counters.Requests.Load(), p.Core.Counters.Refused.Load()
	s.Calls = len(p.Core.Calls())
	set := p.Core.Settings()
	for _, peer := range set.Peers {
		st := p.Core.PeerStats(peer.Name)
		ip := IBCFPeer{Name: peer.Name, URI: peer.URI, Addresses: []string{}, Trusted: peer.Trusted, Emergency: peer.Emergency,
			Refer: peer.Refer, Subscribe: peer.Subscribe, Auth: peer.Auth != nil, In: st.In, Out: st.Out, Active: st.Active, Refused: st.Refused,
			LastRefusal: st.LastRefusal, LastRefusalAt: when(st.LastRefusalAt)}
		for _, a := range peer.Addresses {
			ip.Addresses = append(ip.Addresses, a.String())
		}
		if rs, ok := p.Core.RegStatus(peer.Name); ok && peer.Registration != nil {
			ip.Registration = &IBCFRegistration{AOR: peer.Registration.AOR, State: string(rs.State),
				Valid: time.Now().Before(rs.Until), Until: when(rs.Until), Code: rs.Code, Reason: rs.Reason, Changed: rs.Changed}
		}
		s.Peers = append(s.Peers, ip)
	}
	pool := func(list []string) []IBCFTarget {
		out := []IBCFTarget{}
		for _, u := range list {
			st := p.Core.PoolStats(u)
			out = append(out, IBCFTarget{URI: u, Tried: st.Tried, Answered: st.Answered, Rejected: st.Rejected, Failed: st.Failed,
				LastFailure: st.LastFailure, LastFailureAt: when(st.LastFailureAt)})
		}
		return out
	}
	s.ICSCF, s.ECSCF = pool(set.ICSCF), pool(set.ECSCF)
	return s
}

func (p IBCF) calls() []IBCFCall {
	out := []IBCFCall{}
	if p.Core == nil {
		return out
	}
	for _, c := range p.Core.Calls() {
		out = append(out, IBCFCall{ID: c.ID, Peer: c.Peer, FromPeer: c.FromPeer, From: c.From, To: c.To, CallID: c.CallID,
			Started: c.Started, Answered: when(c.Answered)})
	}
	return out
}

// Register adds the routes.
func (p IBCF) Register(a huma.API) {
	registerSettings(a, p.Settings)
	huma.Get(a, mgmt.BasePath+"/health", func(context.Context, *struct{}) (*struct{ Body Health }, error) {
		return &struct{ Body Health }{Health{"ok"}}, nil
	})
	huma.Get(a, mgmt.BasePath+"/status", func(context.Context, *struct{}) (*struct{ Body IBCFStatus }, error) {
		return &struct{ Body IBCFStatus }{p.status()}, nil
	})
	huma.Get(a, mgmt.BasePath+"/logs", func(context.Context, *struct{}) (*struct{ Body []LogLine }, error) {
		return &struct{ Body []LogLine }{logLines(p.Logs)}, nil
	}, func(o *huma.Operation) { o.Description = "The most recent log records, oldest first." })
	huma.Get(a, mgmt.BasePath+"/calls", func(context.Context, *struct{}) (*struct{ Body []IBCFCall }, error) {
		return &struct{ Body []IBCFCall }{p.calls()}, nil
	}, func(o *huma.Operation) { o.Description = "Calls in progress, through the IBCF." })
	huma.Delete(a, mgmt.BasePath+"/calls", func(_ context.Context, in *ReleaseInput) (*struct{}, error) {
		if p.Core == nil {
			return nil, huma.Error503ServiceUnavailable("not running")
		}
		if err := p.Core.Release(in.ID, "released through the API"); errors.Is(err, ibcf.ErrNoCall) {
			return nil, huma.Error404NotFound(err.Error())
		} else if err != nil {
			return nil, err
		}
		return nil, nil
	}, func(o *huma.Operation) {
		o.Description = "Releases a call: a BYE to each side once answered, else a CANCEL toward the callee and 480 to the " +
			"caller (TS 24.229 §5.10.2.4, §5.10.3.4)."
		o.DefaultStatus = 204
	})
}

// Metrics writes Prometheus text.
func (p IBCF) Metrics(w io.Writer) {
	s := p.status()
	one := func(name, kind, help, labels string, v any) {
		fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s %s\n%s%s %v\n", name, help, name, kind, name, labels, v)
	}
	one("ibcf_build_info", "gauge", "Build information.", fmt.Sprintf("{version=%q}", s.Version), 1)
	fmt.Fprintf(w, "# HELP ibcf_sip_messages_total SIP messages parsed.\n# TYPE ibcf_sip_messages_total counter\n")
	for _, side := range []struct {
		name string
		c    SIPCounters
	}{{"inside", s.Inside}, {"outside", s.Outside}} {
		fmt.Fprintf(w, "ibcf_sip_messages_total{side=%q,network=\"udp\"} %d\nibcf_sip_messages_total{side=%q,network=\"tcp\"} %d\n",
			side.name, side.c.UDPMessages, side.name, side.c.TCPMessages)
	}
	one("ibcf_requests_total", "counter", "Requests outside a dialog, both sides.", "", s.Requests)
	one("ibcf_refused_total", "counter", "Requests answered here with an error.", "", s.Refused)
	one("ibcf_calls", "gauge", "Calls in progress.", "", s.Calls)
	if len(s.Peers) > 0 {
		for _, m := range []struct {
			name, kind, help string
			get              func(IBCFPeer) uint64
		}{
			{"ibcf_peer_in_total", "counter", "Calls and requests from the peer.", func(x IBCFPeer) uint64 { return x.In }},
			{"ibcf_peer_out_total", "counter", "Calls and requests to the peer.", func(x IBCFPeer) uint64 { return x.Out }},
			{"ibcf_peer_refused_total", "counter", "Requests from the peer refused.", func(x IBCFPeer) uint64 { return x.Refused }},
			{"ibcf_peer_active", "gauge", "Calls in progress with the peer.", func(x IBCFPeer) uint64 { return x.Active }},
		} {
			fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s %s\n", m.name, m.help, m.name, m.kind)
			for _, x := range s.Peers {
				fmt.Fprintf(w, "%s{peer=%q} %d\n", m.name, x.Name, m.get(x))
			}
		}
	}
	first := true
	for _, x := range s.Peers {
		if x.Registration == nil {
			continue
		}
		if first {
			fmt.Fprintf(w, "# HELP ibcf_peer_registered A binding with the peer is in place (1) or not (0).\n# TYPE ibcf_peer_registered gauge\n")
			first = false
		}
		v := 0
		if x.Registration.Valid {
			v = 1
		}
		fmt.Fprintf(w, "ibcf_peer_registered{peer=%q} %d\n", x.Name, v)
	}
	targets := append(append([]IBCFTarget{}, s.ICSCF...), s.ECSCF...)
	if len(targets) > 0 {
		for _, m := range []struct {
			name, help string
			get        func(IBCFTarget) uint64
		}{
			{"ibcf_target_tried_total", "Requests sent to the pool entry.", func(t IBCFTarget) uint64 { return t.Tried }},
			{"ibcf_target_answered_total", "2xx responses from the pool entry.", func(t IBCFTarget) uint64 { return t.Answered }},
			{"ibcf_target_failed_total", "Times the pool entry was given up.", func(t IBCFTarget) uint64 { return t.Failed }},
		} {
			fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s counter\n", m.name, m.help, m.name)
			for _, t := range targets {
				fmt.Fprintf(w, "%s{target=%q} %d\n", m.name, t.URI, m.get(t))
			}
		}
	}
	one("ibcf_rtpengine_calls", "gauge", "Calls at rtpengine.", "", s.RTPEngine.Calls)
	one("ibcf_rtpengine_failed_total", "counter", "Offers and answers rtpengine did not handle.", "", s.RTPEngine.Failed)
	one("ibcf_rtpengine_delete_failed_total", "counter", "Calls not deleted at rtpengine.", "", s.RTPEngine.DeleteFailed)
}
