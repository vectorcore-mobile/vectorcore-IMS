package api

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sort"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"vectorcore-ims/internal/config"
	"vectorcore-ims/internal/logs"
	"vectorcore-ims/internal/mgmt"
	"vectorcore-ims/internal/transport"
	"vectorcore-ims/roles/ecscf"
)

// ECSCFStatus is the E-CSCF's state. Counters are totals since start.
type ECSCFStatus struct {
	Role      string      `json:"role" enum:"ecscf"`
	Version   string      `json:"version"`
	BuildDate string      `json:"build_date"`
	StartedAt time.Time   `json:"started_at"`
	SIPListen string      `json:"sip_listen"`
	SIP       SIPCounters `json:"sip"`

	Emergency    uint64 `json:"emergency" doc:"Emergency requests routed to a PSAP."`
	Answered     uint64 `json:"answered" doc:"Emergency calls answered."`
	Failed       uint64 `json:"failed" doc:"Emergency requests no PSAP accepted."`
	Rejected     uint64 `json:"rejected" doc:"Requests answered here with an error (non-emergency requests included)."`
	Released     uint64 `json:"released" doc:"Calls released through this API."`
	Redirects    uint64 `json:"redirects" doc:"Redirects (3xx) from the PSAP side followed."`
	LRF          bool   `json:"lrf" doc:"Whether emergency requests go to the LRF first (emergency.lrf.enabled)."`
	LRFQueries   uint64 `json:"lrf_queries" doc:"Requests sent to the LRF."`
	LRFRedirects uint64 `json:"lrf_redirects" doc:"Redirects (3xx) from the LRF used."`
	LRFFallbacks uint64 `json:"lrf_fallbacks" doc:"Requests sent to the configured routes because the LRF gave no usable redirect in time."`
	Calls        int    `json:"calls" doc:"Emergency calls held."`
	AdminRelease bool   `json:"admin_release" doc:"Whether this API may release calls (calls.admin_release)."`

	Routes    []ECSCFRoute `json:"routes" nullable:"false"`
	Heartbeat []ECSCFBeat  `json:"heartbeat" nullable:"false" doc:"OPTIONS heartbeat of each first hop; empty when emergency.heartbeat is 0s."`
}

// ECSCFBeat is the heartbeat state of one first hop (PSAP, IBCF or BGCF).
type ECSCFBeat struct {
	URI      string     `json:"uri"`
	Up       bool       `json:"up" doc:"The last OPTIONS was answered (any final response)."`
	Code     int        `json:"code" doc:"Its final response code; 0 for none."`
	LastSent *time.Time `json:"last_sent,omitempty"`
	LastOK   *time.Time `json:"last_ok,omitempty" doc:"Last time one was answered."`
}

// ECSCFRoute is the PSAPs of one emergency service URN, in order.
type ECSCFRoute struct {
	URN     string   `json:"urn"`
	Targets []string `json:"targets" nullable:"false"`
}

// ECSCFCall is one emergency call held.
type ECSCFCall struct {
	ID       string    `json:"id" doc:"Names the call for DELETE /calls."`
	CallID   string    `json:"call_id"`
	URN      string    `json:"urn" doc:"Emergency service URN."`
	From     string    `json:"from" doc:"From of the INVITE: the caller."`
	PSAP     string    `json:"psap" doc:"Contact of the answering side."`
	Started  time.Time `json:"started" doc:"When it was answered."`
	Released bool      `json:"released" doc:"Being released."`
}

// ECSCF serves the E-CSCF's data. SIP and Core may be nil when only the API
// description is needed.
type ECSCF struct {
	Version, BuildDate string
	StartedAt          time.Time
	SIP                *transport.Server
	Core               *ecscf.ECSCF
	Logs               *logs.Ring      // nil: no records shown
	Settings           *config.Manager // nil: GET and PUT /settings answer 503
}

func (p ECSCF) status() ECSCFStatus {
	s := ECSCFStatus{Role: "ecscf", Version: p.Version, BuildDate: p.BuildDate, StartedAt: p.StartedAt, Routes: []ECSCFRoute{},
		Heartbeat: []ECSCFBeat{}}
	if p.SIP != nil {
		c := &p.SIP.Counters
		s.SIPListen = p.SIP.Addr().String()
		s.SIP = SIPCounters{c.UDPMessages.Load(), c.TCPMessages.Load(), c.ParseErrors.Load(), c.TCPRefused.Load(), c.TCPOpen.Load()}
	}
	if p.Core != nil {
		c := &p.Core.Counters
		s.Emergency, s.Answered, s.Failed, s.Rejected, s.Released = c.Emergency.Load(), c.Answered.Load(), c.Failed.Load(),
			c.Rejected.Load(), c.Released.Load()
		s.Redirects = c.Redirects.Load()
		s.LRF = p.Core.LRFEnabled()
		s.LRFQueries, s.LRFRedirects, s.LRFFallbacks = c.LRFQueries.Load(), c.LRFRedirects.Load(), c.LRFFallbacks.Load()
		for _, b := range p.Core.Beats() {
			x := ECSCFBeat{URI: b.URI, Up: b.Up, Code: b.Code}
			if !b.LastSent.IsZero() {
				x.LastSent = &b.LastSent
			}
			if !b.LastOK.IsZero() {
				x.LastOK = &b.LastOK
			}
			s.Heartbeat = append(s.Heartbeat, x)
		}
		s.Calls = len(p.Core.Calls())
		set := p.Core.Settings()
		s.AdminRelease = set.AdminRelease
		for urn, list := range set.Routes {
			r := ECSCFRoute{URN: urn, Targets: []string{}}
			for _, t := range list {
				r.Targets = append(r.Targets, t.String())
			}
			s.Routes = append(s.Routes, r)
		}
		sort.Slice(s.Routes, func(i, j int) bool { return s.Routes[i].URN < s.Routes[j].URN })
	}
	return s
}

func (p ECSCF) calls() []ECSCFCall {
	out := []ECSCFCall{}
	if p.Core == nil {
		return out
	}
	for _, c := range p.Core.Calls() {
		out = append(out, ECSCFCall{c.ID, c.CallID, c.URN, c.From, c.PSAP, c.Started, c.Released})
	}
	return out
}

// ReleaseInput names the call to release.
type ReleaseInput struct {
	ID string `query:"id" required:"true" doc:"The call's id from GET /calls."`
}

// Register adds the routes.
func (p ECSCF) Register(a huma.API) {
	registerSettings(a, p.Settings)
	huma.Get(a, mgmt.BasePath+"/health", func(context.Context, *struct{}) (*struct{ Body Health }, error) {
		return &struct{ Body Health }{Health{"ok"}}, nil
	})
	huma.Get(a, mgmt.BasePath+"/status", func(context.Context, *struct{}) (*struct{ Body ECSCFStatus }, error) {
		return &struct{ Body ECSCFStatus }{p.status()}, nil
	})
	huma.Get(a, mgmt.BasePath+"/logs", func(context.Context, *struct{}) (*struct{ Body []LogLine }, error) {
		return &struct{ Body []LogLine }{logLines(p.Logs)}, nil
	}, func(o *huma.Operation) { o.Description = "The most recent log records, oldest first." })
	huma.Get(a, mgmt.BasePath+"/calls", func(context.Context, *struct{}) (*struct{ Body []ECSCFCall }, error) {
		return &struct{ Body []ECSCFCall }{p.calls()}, nil
	}, func(o *huma.Operation) { o.Description = "Emergency calls held, oldest first." })
	huma.Delete(a, mgmt.BasePath+"/calls", func(_ context.Context, in *ReleaseInput) (*struct{}, error) {
		if p.Core == nil {
			return nil, huma.Error503ServiceUnavailable("not running")
		}
		switch err := p.Core.Release(in.ID); {
		case errors.Is(err, ecscf.ErrNotAllowed):
			return nil, huma.Error403Forbidden(err.Error())
		case errors.Is(err, ecscf.ErrNoCall):
			return nil, huma.Error404NotFound(err.Error())
		case err != nil:
			return nil, err
		}
		return nil, nil
	}, func(o *huma.Operation) {
		o.Description = "Releases an emergency call: a BYE to each side, built from the state saved from its INVITE " +
			"(TS 24.229 §5.11.2 step 10). Only when calls.admin_release is true."
		o.DefaultStatus = 204
	})
}

// Metrics writes Prometheus text.
func (p ECSCF) Metrics(w io.Writer) {
	s := p.status()
	one := func(name, kind, help, labels string, v any) {
		fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s %s\n%s%s %v\n", name, help, name, kind, name, labels, v)
	}
	one("ecscf_build_info", "gauge", "Build information.", fmt.Sprintf("{version=%q}", s.Version), 1)
	fmt.Fprintf(w, "# HELP ecscf_sip_messages_total SIP messages parsed.\n# TYPE ecscf_sip_messages_total counter\n")
	fmt.Fprintf(w, "ecscf_sip_messages_total{network=\"udp\"} %d\necscf_sip_messages_total{network=\"tcp\"} %d\n", s.SIP.UDPMessages, s.SIP.TCPMessages)
	one("ecscf_sip_parse_errors_total", "counter", "SIP messages refused.", "", s.SIP.ParseErrors)
	one("ecscf_sip_tcp_refused_total", "counter", "TCP connections over the limit.", "", s.SIP.TCPRefused)
	one("ecscf_sip_tcp_open", "gauge", "Open SIP TCP connections.", "", s.SIP.TCPOpen)
	one("ecscf_emergency_total", "counter", "Emergency requests routed to a PSAP.", "", s.Emergency)
	one("ecscf_answered_total", "counter", "Emergency calls answered.", "", s.Answered)
	one("ecscf_failed_total", "counter", "Emergency requests no PSAP accepted.", "", s.Failed)
	one("ecscf_rejected_total", "counter", "Requests answered here with an error.", "", s.Rejected)
	one("ecscf_released_total", "counter", "Calls released through the API.", "", s.Released)
	one("ecscf_calls", "gauge", "Emergency calls held.", "", s.Calls)
	one("ecscf_redirects_total", "counter", "Redirects from the PSAP side followed.", "", s.Redirects)
	one("ecscf_lrf_queries_total", "counter", "Requests sent to the LRF.", "", s.LRFQueries)
	one("ecscf_lrf_redirects_total", "counter", "Redirects from the LRF used.", "", s.LRFRedirects)
	one("ecscf_lrf_fallbacks_total", "counter", "Requests sent to the configured routes for want of a usable LRF redirect.", "", s.LRFFallbacks)
	if len(s.Heartbeat) > 0 {
		fmt.Fprintf(w, "# HELP ecscf_heartbeat_up Whether the last OPTIONS to a first hop was answered.\n# TYPE ecscf_heartbeat_up gauge\n")
		for _, b := range s.Heartbeat {
			v := 0
			if b.Up {
				v = 1
			}
			fmt.Fprintf(w, "ecscf_heartbeat_up{uri=%q} %d\n", b.URI, v)
		}
	}
}
