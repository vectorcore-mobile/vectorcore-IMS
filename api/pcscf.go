// Package api holds the huma handlers.
package api

import (
	"context"
	"fmt"
	"io"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"vectorcore-ims/internal/mgmt"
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
}

// PCSCF serves the P-CSCF's data. SIP and Core may be nil when only the API
// description is needed.
type PCSCF struct {
	Version, BuildDate string
	StartedAt          time.Time
	SIP                *transport.Server
	Core               *pcscf.PCSCF
}

func (p PCSCF) status() Status {
	s := Status{Role: "pcscf", Version: p.Version, BuildDate: p.BuildDate, StartedAt: p.StartedAt}
	if p.SIP != nil {
		c := &p.SIP.Counters
		s.SIPListen = p.SIP.Addr().String()
		s.SIP = SIPCounters{c.UDPMessages.Load(), c.TCPMessages.Load(), c.ParseErrors.Load(), c.TCPRefused.Load(), c.TCPOpen.Load()}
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
	one("pcscf_sip_tcp_open", "gauge", "Open SIP TCP connections.", "", s.SIP.TCPOpen)
}
