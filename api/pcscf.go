// Package api holds the huma handlers.
package api

import (
	"context"
	"fmt"
	"io"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"vectorcore-ims/internal/diameter"
	"vectorcore-ims/internal/mgmt"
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
}

// Status describes the running process. Role tells the web UI which pages to show.
type Status struct {
	Role          string      `json:"role" enum:"pcscf,icscf,scscf,ecscf"`
	Version       string      `json:"version"`
	BuildDate     string      `json:"build_date"`
	StartedAt     time.Time   `json:"started_at"`
	SIPListen     string      `json:"sip_listen"`
	SIP           SIPCounters `json:"sip"`
	Registrations int         `json:"registrations"`
	Dialogs       int         `json:"dialogs"`
	Discarded     uint64      `json:"discarded"`

	Rx       RxStatus       `json:"rx"`
	Diameter []DiameterPeer `json:"diameter" nullable:"false"`
}

// PCSCF serves the P-CSCF's data. SIP and Core may be nil when only the API
// description is needed, Rx and Diameter also when Rx is off.
type PCSCF struct {
	Version, BuildDate string
	StartedAt          time.Time
	SIP                *transport.Server
	Core               *pcscf.PCSCF
	Rx                 *rx.Client
	Diameter           *diameter.Pool
}

func (p PCSCF) status() Status {
	s := Status{Role: "pcscf", Diameter: []DiameterPeer{}, Version: p.Version, BuildDate: p.BuildDate, StartedAt: p.StartedAt}
	if p.SIP != nil {
		c := &p.SIP.Counters
		s.SIPListen = p.SIP.Addr().String()
		s.SIP = SIPCounters{c.UDPMessages.Load(), c.TCPMessages.Load(), c.ParseErrors.Load(), c.TCPRefused.Load(), c.TCPOpen.Load()}
	}
	if p.Rx != nil {
		c := &p.Rx.Counters
		s.Rx = RxStatus{true, p.Rx.Open(), c.Requests.Load(), c.Refused.Load(), c.NoAnswer.Load(), c.Aborts.Load(), c.TerminateFailed.Load()}
	}
	if p.Diameter != nil {
		for _, d := range p.Diameter.Status() {
			s.Diameter = append(s.Diameter, DiameterPeer{d.Name, d.Transport, d.State, d.RemoteFQDN})
		}
	}
	if p.Core != nil {
		s.Registrations, s.Dialogs = p.Core.Counts()
		s.Discarded = p.Core.Discarded.Load()
	}
	return s
}

// Register adds the routes.
func (p PCSCF) Register(a huma.API) {
	huma.Get(a, mgmt.BasePath+"/health", func(context.Context, *struct{}) (*struct{ Body Health }, error) {
		return &struct{ Body Health }{Health{"ok"}}, nil
	})
	huma.Get(a, mgmt.BasePath+"/status", func(context.Context, *struct{}) (*struct{ Body Status }, error) {
		return &struct{ Body Status }{p.status()}, nil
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
	one("pcscf_rx_sessions", "gauge", "Rx sessions open.", "", s.Rx.Sessions)
	one("pcscf_rx_requests_total", "counter", "AA-Requests sent.", "", s.Rx.Requests)
	one("pcscf_rx_refused_total", "counter", "AA-Requests refused.", "", s.Rx.Refused)
	one("pcscf_rx_no_answer_total", "counter", "AA-Requests without a decision.", "", s.Rx.NoAnswer)
	one("pcscf_rx_aborts_total", "counter", "Sessions aborted by the PCRF.", "", s.Rx.Aborts)
	one("pcscf_rx_terminate_failed_total", "counter", "Sessions not closed at the PCRF.", "", s.Rx.TerminateFailed)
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
	one("pcscf_sip_tcp_open", "gauge", "Open SIP TCP connections.", "", s.SIP.TCPOpen)
}
