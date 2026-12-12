// Package api holds the huma handlers.
package api

import (
	"context"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"vectorcore-ims/internal/config"
	"vectorcore-ims/internal/diameter"
	"vectorcore-ims/internal/logs"
	"vectorcore-ims/internal/mgmt"
	"vectorcore-ims/internal/n5"
	"vectorcore-ims/internal/rtpengine"
	"vectorcore-ims/internal/rx"
	"vectorcore-ims/internal/transport"
	"vectorcore-ims/roles/pcscf"
)

// Health is the liveness answer.
type Health struct {
	Status string `json:"status" example:"ok"`
}

// SIPCounters are totals since start.
type SIPCounters struct {
	UDPMessages uint64 `json:"udp_messages"`
	TCPMessages uint64 `json:"tcp_messages"`
	ParseErrors uint64 `json:"parse_errors"`
	TCPRefused  uint64 `json:"tcp_refused"`
	TCPOpen     int64  `json:"tcp_open"`
}

// DiameterPeer is one Diameter connection.
type DiameterPeer struct {
	Name      string `json:"name"`
	Transport string `json:"transport"`
	State     string `json:"state"`
	Remote    string `json:"remote"`
}

// RxStatus is the Rx interface. Counters are totals since start.
type RxStatus struct {
	Enabled         bool   `json:"enabled"`
	Sessions        int    `json:"sessions"`
	Requests        uint64 `json:"requests"`
	Refused         uint64 `json:"refused"`
	NoAnswer        uint64 `json:"no_answer"`
	Aborts          uint64 `json:"aborts"`
	TerminateFailed uint64 `json:"terminate_failed"`
	// Restoration requests (TS 29.214 §4.4.7): sent, failed, and answered
	// without support for P-CSCF restoration.
	Restores           uint64 `json:"restores"`
	RestoreFailed      uint64 `json:"restore_failed"`
	RestoreUnsupported uint64 `json:"restore_unsupported"`
}

// N5Status is the N5 interface to the PCF (TS 29.514). Counters are totals
// since start.
type N5Status struct {
	Enabled bool `json:"enabled"`
	// PCF is the configured apiRoot, or "" when the SCP finds one; SCP is "" when
	// requests go straight to the PCF.
	PCF          string `json:"pcf"`
	SCP          string `json:"scp"`
	Sessions     int    `json:"sessions"`
	Requests     uint64 `json:"requests"`
	Refused      uint64 `json:"refused"`
	NoAnswer     uint64 `json:"no_answer"`
	Terminations uint64 `json:"terminations"`
	DeleteFailed uint64 `json:"delete_failed"`
}

// RTPEngineServer is one media server.
type RTPEngineServer struct {
	Address string           `json:"address"`
	State   string           `json:"state" enum:"unknown,up,down"`
	Codecs  []RTPEngineCodec `json:"codecs" nullable:"false"`
}

// RTPEngineCodec is one codec the admin listed.
type RTPEngineCodec struct {
	Name  string `json:"name"`
	State string `json:"state" enum:"untested,supported,unsupported"`
}

// RTPEngineStatus is the media servers. Counters are totals since start.
type RTPEngineStatus struct {
	Enabled      bool              `json:"enabled"`
	Calls        int               `json:"calls"`
	Commands     uint64            `json:"commands"`
	Failed       uint64            `json:"failed"`
	DeleteFailed uint64            `json:"delete_failed"`
	Servers      []RTPEngineServer `json:"servers" nullable:"false"`
}

// Status describes the running process. Role tells the web UI which pages to show.
type Status struct {
	Role          string      `json:"role" enum:"pcscf,icscf,scscf,ecscf,bgcf,ibcf"`
	Version       string      `json:"version"`
	BuildDate     string      `json:"build_date"`
	StartedAt     time.Time   `json:"started_at"`
	SIPListen     string      `json:"sip_listen"`
	SIP           SIPCounters `json:"sip"`
	Registrations int         `json:"registrations"`
	IPsecEnabled  bool        `json:"ipsec_enabled"`
	IPsecSets     int         `json:"ipsec_sets"`
	Dialogs       int         `json:"dialogs"`
	Discarded     uint64      `json:"discarded"`
	Flood         FloodStatus `json:"flood"`

	Rx       RxStatus       `json:"rx"`
	N5       N5Status       `json:"n5"`
	Diameter []DiameterPeer `json:"diameter" nullable:"false"`

	RTPEngine RTPEngineStatus `json:"rtpengine"`
}

// IPsecSession is the IPsec connection set a phone uses now.
type IPsecSession struct {
	Integrity       string `json:"integrity" example:"hmac-sha-1-96"`
	Encryption      string `json:"encryption" example:"aes-cbc"`
	PhoneClientPort uint16 `json:"phone_client_port"`
	PhoneServerPort uint16 `json:"phone_server_port"`
	OurClientPort   uint16 `json:"our_client_port"`
	OurServerPort   uint16 `json:"our_server_port"`
	RenewalWaiting  bool   `json:"renewal_waiting" doc:"A newer set exists that the phone has not used yet."`
}

// Phone is one registered phone.
type Phone struct {
	Registration string        `json:"registration"`
	Number       string        `json:"number"`
	Model        string        `json:"model" doc:"What the phone calls itself (User-Agent)."`
	Address      string        `json:"address"`
	Network      string        `json:"network" enum:"udp,tcp"`
	Expires      time.Time     `json:"expires"`
	SignedOff    bool          `json:"signed_off"`
	Dialogs      int           `json:"dialogs"`
	IPsec        bool          `json:"ipsec"`
	Session      *IPsecSession `json:"ipsec_session,omitempty"`
}

// LogLine is one log record.
type LogLine struct {
	Time    time.Time  `json:"time"`
	Level   string     `json:"level" doc:"DEBUG, INFO, WARN or ERROR."`
	Message string     `json:"message"`
	Fields  []LogField `json:"fields" nullable:"false"`
}

// LogField is one detail of a log record, in the order it was logged.
type LogField struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

func (p PCSCF) logLines() []LogLine { return logLines(p.Logs) }

// logLines returns the recent records of r; none when r is nil.
func logLines(r *logs.Ring) []LogLine {
	out := []LogLine{}
	if r == nil {
		return out
	}
	for _, e := range r.Recent() {
		l := LogLine{Time: e.Time, Level: e.Level.String(), Message: e.Message, Fields: []LogField{}}
		for _, f := range e.Fields {
			l.Fields = append(l.Fields, LogField{f.Key, f.Value})
		}
		out = append(out, l)
	}
	return out
}

// Call is one active call.
type Call struct {
	ID         string     `json:"id"`
	Direction  string     `json:"direction" enum:"outgoing,incoming" doc:"Seen from the phone."`
	Number     string     `json:"number" doc:"The phone here."`
	Far        string     `json:"far" doc:"The other side. Empty if withheld or not known."`
	Withheld   bool       `json:"withheld" doc:"The caller asked for privacy."`
	State      string     `json:"state" enum:"setup,answered"`
	Started    time.Time  `json:"started"`
	Answered   *time.Time `json:"answered,omitempty"`
	PhoneCodec string     `json:"phone_codec" doc:"First speech codec of the last answer. Empty until there is one."`
	FarCodec   string     `json:"far_codec"`
	Transcoded bool       `json:"transcoded"`
	RTPEngine  bool       `json:"rtpengine"`
}

func (p PCSCF) calls() []Call {
	out := []Call{}
	if p.Core == nil {
		return out
	}
	for _, x := range p.Core.Calls() {
		y := Call{ID: x.ID, Direction: "incoming", Number: x.Number, Far: x.Far, Withheld: x.Withheld, State: "setup", Started: x.Started,
			PhoneCodec: x.PhoneCodec, FarCodec: x.FarCodec, Transcoded: x.Transcoded, RTPEngine: x.RTPEngine}
		if x.Outgoing {
			y.Direction = "outgoing"
		}
		if !x.Answered.IsZero() {
			y.State, y.Answered = "answered", &x.Answered
		}
		out = append(out, y)
	}
	return out
}

func (p PCSCF) phones() []Phone {
	out := []Phone{}
	if p.Core == nil {
		return out
	}
	for _, x := range p.Core.Phones() {
		y := Phone{Registration: x.Registration, Number: x.Number, Model: x.Model, Address: x.Address.String(), Network: x.Network, Expires: x.Until,
			SignedOff: x.SignedOff, Dialogs: x.Dialogs, IPsec: x.IPsec}
		if x.IPsec {
			y.Session = &IPsecSession{x.Integrity, x.Encryption, x.PhoneClientPort, x.PhoneServerPort, x.OurClientPort, x.OurServerPort, x.RenewalWaiting}
		}
		out = append(out, y)
	}
	return out
}

// PCSCF serves the P-CSCF's data. SIP and Core may be nil when only the API
// description is needed, Rx and Diameter also when Rx is off.
type PCSCF struct {
	Version, BuildDate string
	StartedAt          time.Time
	SIP                *transport.Server
	Core               *pcscf.PCSCF
	Rx                 *rx.Client
	N5                 *n5.Client // nil when N5 is off
	// N5PCF and N5SCP are shown on the status page.
	N5PCF, N5SCP string
	Diameter     *diameter.Pool
	Relay        *rtpengine.Client // nil when rtpengine is off
	Logs         *logs.Ring        // nil: no records shown
	Settings     *config.Manager   // nil: GET and PUT /settings answer 503
}

func (p PCSCF) status() Status {
	s := Status{Role: "pcscf", Diameter: []DiameterPeer{}, Version: p.Version, BuildDate: p.BuildDate, StartedAt: p.StartedAt}
	if p.SIP != nil {
		c := &p.SIP.Counters
		s.SIPListen = p.SIP.Addr().String()
		s.SIP = SIPCounters{c.UDPMessages.Load(), c.TCPMessages.Load(), c.ParseErrors.Load(), c.TCPRefused.Load(), c.TCPOpen.Load()}
	}
	if p.Core != nil {
		s.IPsecEnabled, s.IPsecSets = p.Core.IPsecEnabled(), p.Core.IPsecSets()
	}
	if p.Rx != nil {
		c := &p.Rx.Counters
		s.Rx = RxStatus{true, p.Rx.Open(), c.Requests.Load(), c.Refused.Load(), c.NoAnswer.Load(), c.Aborts.Load(), c.TerminateFailed.Load(),
			c.Restores.Load(), c.RestoreFailed.Load(), c.RestoreUnsupported.Load()}
	}
	if p.N5 != nil {
		c := &p.N5.Counters
		s.N5 = N5Status{true, p.N5PCF, p.N5SCP, p.N5.Open(), c.Requests.Load(), c.Refused.Load(), c.NoAnswer.Load(), c.Terminations.Load(), c.DeleteFailed.Load()}
	}
	s.RTPEngine.Servers = []RTPEngineServer{}
	if p.Relay != nil {
		c := &p.Relay.Counters
		s.RTPEngine.Enabled, s.RTPEngine.Calls = true, p.Relay.Open()
		s.RTPEngine.Commands, s.RTPEngine.Failed, s.RTPEngine.DeleteFailed = c.Commands.Load(), c.Failed.Load(), c.DeleteFailed.Load()
		for _, v := range p.Relay.Status() {
			codecs := []RTPEngineCodec{}
			for _, x := range v.Codecs {
				codecs = append(codecs, RTPEngineCodec{x.Name, x.State})
			}
			s.RTPEngine.Servers = append(s.RTPEngine.Servers, RTPEngineServer{v.Addr.String(), v.State, codecs})
		}
	}
	if p.Diameter != nil {
		for _, d := range p.Diameter.Status() {
			s.Diameter = append(s.Diameter, DiameterPeer{d.Name, d.Transport, d.State, d.RemoteFQDN})
		}
	}
	if p.Core != nil {
		s.Registrations, s.Dialogs = p.Core.Counts()
		s.Discarded = p.Core.Discarded.Load()
		s.Flood.Dropped, s.Flood.Bans = p.Core.Flooded.Load(), p.Core.FloodBans.Load()
		s.Flood.Banned = []BannedSource{}
		for a, until := range p.Core.Banned() {
			s.Flood.Banned = append(s.Flood.Banned, BannedSource{a.String(), until})
		}
		slices.SortFunc(s.Flood.Banned, func(x, y BannedSource) int { return strings.Compare(x.Address, y.Address) })
	}
	return s
}

// FloodStatus is the flood limit's work since start.
type FloodStatus struct {
	Dropped uint64         `json:"dropped" doc:"New requests dropped from banned sources."`
	Bans    uint64         `json:"bans" doc:"Sources banned."`
	Banned  []BannedSource `json:"banned" nullable:"false"`
}

// BannedSource is one source banned now.
type BannedSource struct {
	Address string    `json:"address"`
	Until   time.Time `json:"until"`
}

// Register adds the routes.
func (p PCSCF) Register(a huma.API) {
	registerSettings(a, p.Settings)
	huma.Get(a, mgmt.BasePath+"/health", func(context.Context, *struct{}) (*struct{ Body Health }, error) {
		return &struct{ Body Health }{Health{"ok"}}, nil
	})
	huma.Get(a, mgmt.BasePath+"/status", func(context.Context, *struct{}) (*struct{ Body Status }, error) {
		return &struct{ Body Status }{p.status()}, nil
	})
	huma.Get(a, mgmt.BasePath+"/registrations", func(context.Context, *struct{}) (*struct{ Body []Phone }, error) {
		return &struct{ Body []Phone }{p.phones()}, nil
	})
	huma.Get(a, mgmt.BasePath+"/logs", func(context.Context, *struct{}) (*struct{ Body []LogLine }, error) {
		return &struct{ Body []LogLine }{p.logLines()}, nil
	}, func(o *huma.Operation) { o.Description = "The most recent log records, oldest first." })
	huma.Get(a, mgmt.BasePath+"/calls", func(context.Context, *struct{}) (*struct{ Body []Call }, error) {
		return &struct{ Body []Call }{p.calls()}, nil
	})
}

// Metrics writes Prometheus text.
func (p PCSCF) Metrics(w io.Writer) {
	s := p.status()
	one := func(name, kind, help, labels string, v any) {
		fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s %s\n%s%s %v\n", name, help, name, kind, name, labels, v)
	}
	one("pcscf_build_info", "gauge", "Build information.", fmt.Sprintf("{version=%q}", s.Version), 1)
	fmt.Fprintf(w, "# HELP pcscf_sip_messages_total SIP messages parsed.\n# TYPE pcscf_sip_messages_total counter\n")
	fmt.Fprintf(w, "pcscf_sip_messages_total{network=\"udp\"} %d\npcscf_sip_messages_total{network=\"tcp\"} %d\n", s.SIP.UDPMessages, s.SIP.TCPMessages)
	one("pcscf_sip_parse_errors_total", "counter", "SIP messages refused.", "", s.SIP.ParseErrors)
	one("pcscf_sip_tcp_refused_total", "counter", "TCP connections over the limit.", "", s.SIP.TCPRefused)
	one("pcscf_registrations", "gauge", "Registered phones.", "", s.Registrations)
	one("pcscf_dialogs", "gauge", "Calls and subscriptions.", "", s.Dialogs)
	one("pcscf_discarded_total", "counter", "Requests from unregistered sources.", "", s.Discarded)
	one("pcscf_flood_dropped_total", "counter", "New requests dropped from banned sources.", "", s.Flood.Dropped)
	one("pcscf_flood_bans_total", "counter", "Sources banned for too many requests.", "", s.Flood.Bans)
	one("pcscf_flood_banned", "gauge", "Sources banned now.", "", len(s.Flood.Banned))
	one("pcscf_ipsec_sets", "gauge", "IPsec association sets up.", "", s.IPsecSets)
	one("pcscf_rx_sessions", "gauge", "Rx sessions open.", "", s.Rx.Sessions)
	one("pcscf_rx_requests_total", "counter", "AA-Requests sent.", "", s.Rx.Requests)
	one("pcscf_rx_refused_total", "counter", "AA-Requests refused.", "", s.Rx.Refused)
	one("pcscf_rx_no_answer_total", "counter", "AA-Requests without a decision.", "", s.Rx.NoAnswer)
	one("pcscf_rx_aborts_total", "counter", "Sessions aborted by the PCRF.", "", s.Rx.Aborts)
	one("pcscf_rx_terminate_failed_total", "counter", "Sessions not closed at the PCRF.", "", s.Rx.TerminateFailed)
	one("pcscf_rx_restores_total", "counter", "P-CSCF restoration requests sent.", "", s.Rx.Restores)
	one("pcscf_rx_restore_failed_total", "counter", "P-CSCF restoration requests without a success answer.", "", s.Rx.RestoreFailed)
	one("pcscf_rx_restore_unsupported_total", "counter", "P-CSCF restoration requests the PCRF does not show support for.", "", s.Rx.RestoreUnsupported)
	one("pcscf_n5_sessions", "gauge", "N5 application sessions open.", "", s.N5.Sessions)
	one("pcscf_n5_requests_total", "counter", "N5 creates and updates sent.", "", s.N5.Requests)
	one("pcscf_n5_refused_total", "counter", "N5 requests refused.", "", s.N5.Refused)
	one("pcscf_n5_no_answer_total", "counter", "N5 requests without a decision.", "", s.N5.NoAnswer)
	one("pcscf_n5_terminations_total", "counter", "Sessions ended by the PCF.", "", s.N5.Terminations)
	one("pcscf_n5_delete_failed_total", "counter", "Sessions not deleted at the PCF.", "", s.N5.DeleteFailed)
	if len(s.Diameter) > 0 {
		fmt.Fprintf(w, "# HELP pcscf_diameter_peer_open Whether the connection is open.\n# TYPE pcscf_diameter_peer_open gauge\n")
		for _, d := range s.Diameter {
			open := 0
			if d.State == diameter.StateOpen.String() {
				open = 1
			}
			fmt.Fprintf(w, "pcscf_diameter_peer_open{peer=%q} %d\n", d.Name, open)
		}
	}
	one("pcscf_rtpengine_calls", "gauge", "Calls at rtpengine.", "", s.RTPEngine.Calls)
	one("pcscf_rtpengine_commands_total", "counter", "Commands sent to rtpengine, without pings.", "", s.RTPEngine.Commands)
	one("pcscf_rtpengine_failed_total", "counter", "Offers and answers rtpengine did not handle.", "", s.RTPEngine.Failed)
	one("pcscf_rtpengine_delete_failed_total", "counter", "Calls not deleted at rtpengine.", "", s.RTPEngine.DeleteFailed)
	if len(s.RTPEngine.Servers) > 0 {
		fmt.Fprintf(w, "# HELP pcscf_rtpengine_up Whether the server answers.\n# TYPE pcscf_rtpengine_up gauge\n")
		for _, v := range s.RTPEngine.Servers {
			up := 0
			if v.State == "up" {
				up = 1
			}
			fmt.Fprintf(w, "pcscf_rtpengine_up{server=%q} %d\n", v.Address, up)
		}
	}
	one("pcscf_sip_tcp_open", "gauge", "Open SIP TCP connections.", "", s.SIP.TCPOpen)
}
