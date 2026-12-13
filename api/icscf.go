package api

import (
	"context"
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
	"vectorcore-ims/roles/icscf"
)

// ICSCFStatus is the I-CSCF's state. Counters are totals since start.
type ICSCFStatus struct {
	Role      string      `json:"role" enum:"icscf"`
	Version   string      `json:"version"`
	BuildDate string      `json:"build_date"`
	StartedAt time.Time   `json:"started_at"`
	SIPListen string      `json:"sip_listen"`
	SIP       SIPCounters `json:"sip"`

	Registrations uint64 `json:"registrations" doc:"REGISTER requests handled."`
	Terminating   uint64 `json:"terminating" doc:"Requests to a user that needed a user location query."`
	Originating   uint64 `json:"originating" doc:"Requests with orig from an application server, for a calling user."`
	PassedOn      uint64 `json:"passed_on" doc:"Requests forwarded on their Route or Request-URI."`
	Rejected      uint64 `json:"rejected" doc:"Requests answered here with an error."`
	NoSCSCF       uint64 `json:"no_scscf" doc:"Times no S-CSCF had the capabilities the HSS asked for."`
	Reselections  uint64 `json:"reselections" doc:"Times another S-CSCF was selected after the assigned one failed (S-CSCF restoration)."`

	Cx       CxStatus       `json:"cx"`
	SCSCF    []SCSCFEntry   `json:"scscf" nullable:"false"`
	Diameter []DiameterPeer `json:"diameter" nullable:"false"`
}

// CxStatus is the Cx interface to the HSS.
type CxStatus struct {
	UARs     uint64 `json:"uars"`
	LIRs     uint64 `json:"lirs"`
	NoAnswer uint64 `json:"no_answer"`
}

// SCSCFEntry is one configured S-CSCF.
type SCSCFEntry struct {
	URI          string   `json:"uri"`
	Capabilities []uint32 `json:"capabilities" nullable:"false"`
}

// ICSCF serves the I-CSCF's data. SIP, Core, Cx and Diameter may be nil when
// only the API description is needed.
type ICSCF struct {
	Version, BuildDate string
	StartedAt          time.Time
	SIP                *transport.Server
	Core               *icscf.ICSCF
	Cx                 *cx.Client
	Diameter           *diameter.Pool
	Logs               *logs.Ring      // nil: no records shown
	Settings           *config.Manager // nil: GET and PUT /settings answer 503
}

func (p ICSCF) status() ICSCFStatus {
	s := ICSCFStatus{Role: "icscf", Version: p.Version, BuildDate: p.BuildDate, StartedAt: p.StartedAt,
		SCSCF: []SCSCFEntry{}, Diameter: []DiameterPeer{}}
	if p.SIP != nil {
		c := &p.SIP.Counters
		s.SIPListen = p.SIP.Addr().String()
		s.SIP = SIPCounters{c.UDPMessages.Load(), c.TCPMessages.Load(), c.ParseErrors.Load(), c.TCPRefused.Load(), c.TCPOpen.Load()}
	}
	if p.Core != nil {
		c := &p.Core.Counters
		s.Registrations, s.Terminating, s.PassedOn = c.Registrations.Load(), c.Terminating.Load(), c.PassedOn.Load()
		s.Rejected, s.NoSCSCF = c.Rejected.Load(), c.NoSCSCF.Load()
		s.Reselections, s.Originating = c.Reselections.Load(), c.Originating.Load()
		for _, x := range p.Core.Settings().SCSCF {
			caps := append([]uint32{}, x.Capabilities...)
			s.SCSCF = append(s.SCSCF, SCSCFEntry{x.URI, caps})
		}
	}
	if p.Cx != nil {
		s.Cx = CxStatus{p.Cx.UARs.Load(), p.Cx.LIRs.Load(), p.Cx.NoAnswer.Load()}
	}
	if p.Diameter != nil {
		for _, d := range p.Diameter.Status() {
			s.Diameter = append(s.Diameter, DiameterPeer{d.Name, d.Transport, d.State, d.RemoteFQDN})
		}
	}
	return s
}

// Register adds the routes.
func (p ICSCF) Register(a huma.API) {
	registerSettings(a, p.Settings)
	huma.Get(a, mgmt.BasePath+"/health", func(context.Context, *struct{}) (*struct{ Body Health }, error) {
		return &struct{ Body Health }{Health{"ok"}}, nil
	})
	huma.Get(a, mgmt.BasePath+"/status", func(context.Context, *struct{}) (*struct{ Body ICSCFStatus }, error) {
		return &struct{ Body ICSCFStatus }{p.status()}, nil
	})
	huma.Get(a, mgmt.BasePath+"/logs", func(context.Context, *struct{}) (*struct{ Body []LogLine }, error) {
		return &struct{ Body []LogLine }{logLines(p.Logs)}, nil
	}, func(o *huma.Operation) { o.Description = "The most recent log records, oldest first." })
}

// Metrics writes Prometheus text.
func (p ICSCF) Metrics(w io.Writer) {
	s := p.status()
	one := func(name, kind, help, labels string, v any) {
		fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s %s\n%s%s %v\n", name, help, name, kind, name, labels, v)
	}
	one("icscf_build_info", "gauge", "Build information.", fmt.Sprintf("{version=%q}", s.Version), 1)
	fmt.Fprintf(w, "# HELP icscf_sip_messages_total SIP messages parsed.\n# TYPE icscf_sip_messages_total counter\n")
	fmt.Fprintf(w, "icscf_sip_messages_total{network=\"udp\"} %d\nicscf_sip_messages_total{network=\"tcp\"} %d\n", s.SIP.UDPMessages, s.SIP.TCPMessages)
	one("icscf_sip_parse_errors_total", "counter", "SIP messages refused.", "", s.SIP.ParseErrors)
	one("icscf_sip_tcp_refused_total", "counter", "TCP connections over the limit.", "", s.SIP.TCPRefused)
	one("icscf_sip_tcp_open", "gauge", "Open SIP TCP connections.", "", s.SIP.TCPOpen)
	one("icscf_registrations_total", "counter", "REGISTER requests handled.", "", s.Registrations)
	one("icscf_terminating_total", "counter", "Requests to a user that needed a user location query.", "", s.Terminating)
	one("icscf_originating_total", "counter", "Requests with orig from an application server, for a calling user.", "", s.Originating)
	one("icscf_passed_on_total", "counter", "Requests forwarded on their Route or Request-URI.", "", s.PassedOn)
	one("icscf_rejected_total", "counter", "Requests answered here with an error.", "", s.Rejected)
	one("icscf_no_scscf_total", "counter", "Times no S-CSCF had the capabilities the HSS asked for.", "", s.NoSCSCF)
	one("icscf_reselections_total", "counter", "Times another S-CSCF was selected after the assigned one failed.", "", s.Reselections)
	one("icscf_cx_uar_total", "counter", "User-Authorization-Requests sent.", "", s.Cx.UARs)
	one("icscf_cx_lir_total", "counter", "Location-Info-Requests sent.", "", s.Cx.LIRs)
	one("icscf_cx_no_answer_total", "counter", "Cx requests without an answer.", "", s.Cx.NoAnswer)
	if len(s.Diameter) > 0 {
		fmt.Fprintf(w, "# HELP icscf_diameter_peer_open Whether the connection is open.\n# TYPE icscf_diameter_peer_open gauge\n")
		for _, d := range s.Diameter {
			open := 0
			if d.State == diameter.StateOpen.String() {
				open = 1
			}
			fmt.Fprintf(w, "icscf_diameter_peer_open{peer=%q} %d\n", d.Name, open)
		}
	}
}
