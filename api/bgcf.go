package api

import (
	"context"
	"fmt"
	"io"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"vectorcore-ims/internal/config"
	"vectorcore-ims/internal/logs"
	"vectorcore-ims/internal/mgmt"
	"vectorcore-ims/internal/transport"
	"vectorcore-ims/roles/bgcf"
)

// BGCFStatus is the BGCF's state. Counters are totals since start.
type BGCFStatus struct {
	Role      string      `json:"role" enum:"bgcf"`
	Version   string      `json:"version"`
	BuildDate string      `json:"build_date"`
	StartedAt time.Time   `json:"started_at"`
	SIPListen string      `json:"sip_listen"`
	SIP       SIPCounters `json:"sip"`

	Requests uint64 `json:"requests" doc:"Initial requests received from trusted senders."`
	Routed   uint64 `json:"routed" doc:"Requests sent to an exit."`
	Refused  uint64 `json:"refused" doc:"Requests answered here with an error (no route, untrusted sender...)."`
	GivenUp  uint64 `json:"given_up" doc:"Exits given up: no response in time, transport error, 408, 500, 503 or 504."`

	LocalNumbers string      `json:"local_numbers" doc:"Where numbers in local format go; empty: refused."`
	Routes       []BGCFRoute `json:"routes" nullable:"false" doc:"The route table in use, in order; numbers in local format last when local_numbers is set."`
}

// BGCFRoute is one route and its exits, in order.
type BGCFRoute struct {
	Match   string       `json:"match" doc:"The pattern, or \"local numbers\"."`
	Tried   uint64       `json:"tried" doc:"Requests routed by it."`
	Targets []BGCFTarget `json:"targets" nullable:"false"`
}

// BGCFTarget is one exit and its counters.
type BGCFTarget struct {
	URI           string     `json:"uri"`
	BGCF          bool       `json:"bgcf" doc:"Another network's BGCF: P-Served-User is kept."`
	IBCF          string     `json:"ibcf,omitempty" doc:"The IBCF of ours the exit is reached through."`
	Tried         uint64     `json:"tried"`
	Answered      uint64     `json:"answered" doc:"2xx responses."`
	Rejected      uint64     `json:"rejected" doc:"Other final responses, passed back to the caller."`
	Failed        uint64     `json:"failed" doc:"Times given up."`
	LastFailure   string     `json:"last_failure,omitempty"`
	LastFailureAt *time.Time `json:"last_failure_at,omitempty"`
}

// BGCF serves the BGCF's data. SIP and Core may be nil when only the API
// description is needed.
type BGCF struct {
	Version, BuildDate string
	StartedAt          time.Time
	SIP                *transport.Server
	Core               *bgcf.BGCF
	Logs               *logs.Ring      // nil: no records shown
	Settings           *config.Manager // nil: GET and PUT /settings answer 503
}

func (p BGCF) status() BGCFStatus {
	s := BGCFStatus{Role: "bgcf", Version: p.Version, BuildDate: p.BuildDate, StartedAt: p.StartedAt, Routes: []BGCFRoute{}}
	if p.SIP != nil {
		c := &p.SIP.Counters
		s.SIPListen = p.SIP.Addr().String()
		s.SIP = SIPCounters{c.UDPMessages.Load(), c.TCPMessages.Load(), c.ParseErrors.Load(), c.TCPRefused.Load(), c.TCPOpen.Load()}
	}
	if p.Core != nil {
		c := &p.Core.Counters
		s.Requests, s.Routed, s.Refused, s.GivenUp = c.Requests.Load(), c.Routed.Load(), c.Refused.Load(), c.GivenUp.Load()
		s.LocalNumbers = p.Core.Settings().LocalNumbers
		for _, r := range p.Core.Routes() {
			br := BGCFRoute{Match: r.Match, Tried: r.Tried, Targets: []BGCFTarget{}}
			for _, t := range r.Targets {
				bt := BGCFTarget{URI: t.URI, BGCF: t.BGCF, IBCF: t.IBCF, Tried: t.Tried, Answered: t.Answered, Rejected: t.Rejected,
					Failed: t.Failed, LastFailure: t.LastFailure}
				if !t.LastFailureAt.IsZero() {
					at := t.LastFailureAt
					bt.LastFailureAt = &at
				}
				br.Targets = append(br.Targets, bt)
			}
			s.Routes = append(s.Routes, br)
		}
	}
	return s
}

// Register adds the routes.
func (p BGCF) Register(a huma.API) {
	registerSettings(a, p.Settings)
	huma.Get(a, mgmt.BasePath+"/health", func(context.Context, *struct{}) (*struct{ Body Health }, error) {
		return &struct{ Body Health }{Health{"ok"}}, nil
	})
	huma.Get(a, mgmt.BasePath+"/status", func(context.Context, *struct{}) (*struct{ Body BGCFStatus }, error) {
		return &struct{ Body BGCFStatus }{p.status()}, nil
	})
	huma.Get(a, mgmt.BasePath+"/logs", func(context.Context, *struct{}) (*struct{ Body []LogLine }, error) {
		return &struct{ Body []LogLine }{logLines(p.Logs)}, nil
	}, func(o *huma.Operation) { o.Description = "The most recent log records, oldest first." })
}

// Metrics writes Prometheus text.
func (p BGCF) Metrics(w io.Writer) {
	s := p.status()
	one := func(name, kind, help, labels string, v any) {
		fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s %s\n%s%s %v\n", name, help, name, kind, name, labels, v)
	}
	one("bgcf_build_info", "gauge", "Build information.", fmt.Sprintf("{version=%q}", s.Version), 1)
	fmt.Fprintf(w, "# HELP bgcf_sip_messages_total SIP messages parsed.\n# TYPE bgcf_sip_messages_total counter\n")
	fmt.Fprintf(w, "bgcf_sip_messages_total{network=\"udp\"} %d\nbgcf_sip_messages_total{network=\"tcp\"} %d\n", s.SIP.UDPMessages, s.SIP.TCPMessages)
	one("bgcf_sip_parse_errors_total", "counter", "SIP messages refused.", "", s.SIP.ParseErrors)
	one("bgcf_sip_tcp_refused_total", "counter", "TCP connections over the limit.", "", s.SIP.TCPRefused)
	one("bgcf_sip_tcp_open", "gauge", "Open SIP TCP connections.", "", s.SIP.TCPOpen)
	one("bgcf_requests_total", "counter", "Initial requests received from trusted senders.", "", s.Requests)
	one("bgcf_routed_total", "counter", "Requests sent to an exit.", "", s.Routed)
	one("bgcf_refused_total", "counter", "Requests answered here with an error.", "", s.Refused)
	one("bgcf_given_up_total", "counter", "Exits given up.", "", s.GivenUp)
	type metric struct {
		name, help string
		get        func(BGCFTarget) uint64
	}
	for _, m := range []metric{
		{"bgcf_exit_tried_total", "Requests sent to the exit.", func(t BGCFTarget) uint64 { return t.Tried }},
		{"bgcf_exit_answered_total", "2xx responses from the exit.", func(t BGCFTarget) uint64 { return t.Answered }},
		{"bgcf_exit_rejected_total", "Other final responses from the exit, passed back.", func(t BGCFTarget) uint64 { return t.Rejected }},
		{"bgcf_exit_failed_total", "Times the exit was given up.", func(t BGCFTarget) uint64 { return t.Failed }},
	} {
		if len(s.Routes) == 0 {
			break
		}
		fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s counter\n", m.name, m.help, m.name)
		for _, r := range s.Routes {
			for _, t := range r.Targets {
				fmt.Fprintf(w, "%s{route=%q,exit=%q} %d\n", m.name, r.Match, t.URI, m.get(t))
			}
		}
	}
}
