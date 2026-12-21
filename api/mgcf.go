package api

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"vectorcore-ims/internal/circuit"
	"vectorcore-ims/internal/config"
	"vectorcore-ims/internal/isup"
	"vectorcore-ims/internal/logs"
	"vectorcore-ims/internal/mgmt"
	"vectorcore-ims/internal/rtpengine"
	"vectorcore-ims/internal/transport"
	"vectorcore-ims/roles/mgcf"
)

// MGCFStatus is the MGCF's state. Counters are totals since start.
type MGCFStatus struct {
	Role          string      `json:"role" enum:"mgcf"`
	Version       string      `json:"version"`
	BuildDate     string      `json:"build_date"`
	StartedAt     time.Time   `json:"started_at"`
	SIPListen     string      `json:"sip_listen" doc:"Our address toward our network (inside)."`
	OutsideListen string      `json:"outside_listen" doc:"Our address toward the trunks."`
	Inside        SIPCounters `json:"sip" doc:"The inside interface's counters."`
	Outside       SIPCounters `json:"outside"`

	Requests uint64 `json:"requests" doc:"Requests outside a dialog, both sides."`
	Refused  uint64 `json:"refused" doc:"Requests answered here with an error."`
	BadISUP  uint64 `json:"bad_isup" doc:"ISUP messages from trunks that could not be read."`
	Calls    int    `json:"calls" doc:"Calls in progress."`

	Trunks    []MGCFTrunk     `json:"trunks" nullable:"false"`
	ICSCF     []MGCFTarget    `json:"icscf" nullable:"false" doc:"Where calls from trunks go, in order."`
	RTPEngine RTPEngineStatus `json:"rtpengine"`
	SIGTRAN   *MGCFSIGTRAN    `json:"sigtran,omitempty" doc:"ISUP over M3UA; left out when off."`
}

// MGCFSIGTRAN is the M3UA side: our links to signalling gateways and the
// destinations we follow.
type MGCFSIGTRAN struct {
	PointCode    string            `json:"point_code"`
	ISUP         uint64            `json:"isup" doc:"ISUP messages received. Not handled yet: there are no circuits."`
	BadISUP      uint64            `json:"bad_isup" doc:"ISUP messages received that could not be read."`
	OtherUser    uint64            `json:"other_user" doc:"Messages for other user parts (SCCP, ...), dropped."`
	CallMessages uint64            `json:"call_messages" doc:"ISUP call messages (IAM, REL, ...) received; not handled yet: no calls over SS7."`
	Links        []MGCFLink        `json:"links" nullable:"false"`
	Destinations []MGCFDestination `json:"destinations" nullable:"false"`
	Circuits     []MGCFCircuits    `json:"circuits" nullable:"false" doc:"Circuit groups; GET /circuits/{group} has each circuit."`
}

// MGCFCircuits is one circuit group: the circuits to one exchange.
type MGCFCircuits struct {
	Name            string `json:"name"`
	PointCode       string `json:"point_code"`
	Circuits        int    `json:"circuits"`
	Idle            int    `json:"idle" doc:"Usable for a new call now."`
	Busy            int    `json:"busy"`
	LocallyBlocked  int    `json:"locally_blocked" doc:"Blocked by us."`
	RemotelyBlocked int    `json:"remotely_blocked" doc:"Blocked by the far end, for maintenance or hardware failure."`
	Resetting       int    `json:"resetting" doc:"Reset sent, not yet acknowledged."`
	Unequipped      int    `json:"unequipped" doc:"The far end said it does not have them (UCIC)."`
	Reachable       bool   `json:"reachable" doc:"The exchange's ISUP can be reached: no MTP pause, user part available."`
}

// MGCFCircuit is one circuit.
type MGCFCircuit struct {
	CIC   uint16   `json:"cic"`
	State []string `json:"state" nullable:"false" doc:"idle, busy, locally-blocked, remotely-blocked, remotely-hardware-blocked, resetting, unequipped."`
}

// CircuitGroupInput names a circuit group.
type CircuitGroupInput struct {
	Group string `path:"group" doc:"The group's name from GET /status."`
}

// CircuitActionInput names circuits of a group.
type CircuitActionInput struct {
	Group  string `path:"group" doc:"The group's name from GET /status."`
	Action string `path:"action" enum:"block,unblock,reset"`
	First  uint16 `query:"first" required:"true" doc:"The first circuit identification code."`
	Count  int    `query:"count" default:"1" minimum:"1" maximum:"4096" doc:"How many codes from first on; all must be in the group."`
}

// MGCFLink is one SCTP association to a signalling gateway (RFC 4666 ASP).
type MGCFLink struct {
	Name        string   `json:"name"`
	Remote      string   `json:"remote"`
	State       string   `json:"state" enum:"down,inactive,active" doc:"Our ASP state toward the gateway."`
	ASState     string   `json:"as_state,omitempty" doc:"The application server's state, from the gateway's last Notify."`
	Standby     bool     `json:"standby" doc:"Another ASP took the traffic over (override mode)."`
	Since       string   `json:"since,omitempty"`
	OutStreams  uint16   `json:"out_streams"`
	LastError   string   `json:"last_error,omitempty"`
	DataIn      uint64   `json:"data_in"`
	DataOut     uint64   `json:"data_out"`
	Discarded   uint64   `json:"discarded" doc:"DATA received and dropped: not active, wrong context or point code."`
	ErrorsSent  uint64   `json:"errors_sent"`
	Unavailable []string `json:"unavailable" nullable:"false" doc:"Point codes the gateway says it cannot reach; /n is a range of n wildcard bits."`
	Congested   []string `json:"congested" nullable:"false"`
}

// MGCFDestination is one point code we follow.
type MGCFDestination struct {
	PointCode           string `json:"point_code"`
	Available           bool   `json:"available" doc:"Reachable through some active link."`
	UserPartUnavailable string `json:"user_part_unavailable,omitempty" doc:"The last DUPU for it."`
}

// MGCFTrunk is one SIP-I trunk and its counters.
type MGCFTrunk struct {
	Name          string     `json:"name"`
	URI           string     `json:"uri"`
	Addresses     []string   `json:"addresses" nullable:"false"`
	Variant       string     `json:"variant" enum:"itu,ansi"`
	Prefixes      []string   `json:"prefixes" nullable:"false"`
	In            uint64     `json:"in" doc:"Calls from the trunk."`
	Out           uint64     `json:"out" doc:"Calls to the trunk."`
	Answered      uint64     `json:"answered" doc:"Calls answered, both ways."`
	Active        uint64     `json:"active" doc:"In progress."`
	Refused       uint64     `json:"refused" doc:"Calls from the trunk refused here."`
	LastRefusal   string     `json:"last_refusal,omitempty"`
	LastRefusalAt *time.Time `json:"last_refusal_at,omitempty"`
}

// MGCFTarget is one I-CSCF.
type MGCFTarget struct {
	URI      string `json:"uri"`
	Tried    uint64 `json:"tried"`
	Answered uint64 `json:"answered" doc:"2xx responses."`
	Rejected uint64 `json:"rejected" doc:"Other final responses, passed back to the trunk."`
	Failed   uint64 `json:"failed" doc:"Times given up: no response in time, transport error, 408, 500, 503 or 504."`
}

// MGCFCall is one call in progress.
type MGCFCall struct {
	ID        string     `json:"id" doc:"Names the call for DELETE /calls."`
	Trunk     string     `json:"trunk"`
	FromTrunk bool       `json:"from_trunk" doc:"true: from the trunk into our network."`
	From      string     `json:"from" doc:"From of the first request, as received."`
	To        string     `json:"to"`
	CallID    string     `json:"call_id" doc:"As received."`
	Started   time.Time  `json:"started"`
	Answered  *time.Time `json:"answered,omitempty"`
}

// MGCF serves the MGCF's data. The pointers may be nil when only the API
// description is needed.
type MGCF struct {
	Version, BuildDate string
	StartedAt          time.Time
	Inside, Outside    *transport.Server
	Core               *mgcf.MGCF
	Relay              *rtpengine.Client // nil when rtpengine is off
	Signalling         *mgcf.Signalling  // nil when SIGTRAN is off
	Logs               *logs.Ring        // nil: no records shown
	Settings           *config.Manager   // nil: GET and PUT /settings answer 503
}

func (p MGCF) status() MGCFStatus {
	s := MGCFStatus{Role: "mgcf", Version: p.Version, BuildDate: p.BuildDate, StartedAt: p.StartedAt, Trunks: []MGCFTrunk{}, ICSCF: []MGCFTarget{}}
	if p.Inside != nil {
		s.SIPListen, s.Inside = p.Inside.Addr().String(), sipCounters(p.Inside)
	}
	if p.Outside != nil {
		s.OutsideListen, s.Outside = p.Outside.Addr().String(), sipCounters(p.Outside)
	}
	s.RTPEngine = relayStatus(p.Relay)
	if p.Signalling != nil {
		s.SIGTRAN = sigtranStatus(p.Signalling)
	}
	if p.Core == nil {
		return s
	}
	c := &p.Core.Counters
	s.Requests, s.Refused, s.BadISUP, s.Calls = c.Requests.Load(), c.Refused.Load(), c.BadISUP.Load(), len(p.Core.Calls())
	set := p.Core.Settings()
	for _, t := range set.Trunks {
		st := p.Core.TrunkStats(t.Name)
		out := MGCFTrunk{Name: t.Name, URI: t.URI, Addresses: []string{}, Variant: "itu", Prefixes: []string{}, In: st.In, Out: st.Out,
			Answered: st.Answered, Active: st.Active, Refused: st.Refused, LastRefusal: st.LastRefusal, LastRefusalAt: when(st.LastRefusalAt)}
		if t.Variant == isup.ANSI {
			out.Variant = "ansi"
		}
		for _, a := range t.Addresses {
			out.Addresses = append(out.Addresses, a.String())
		}
		for _, v := range t.Prefixes {
			out.Prefixes = append(out.Prefixes, "+"+v)
		}
		s.Trunks = append(s.Trunks, out)
	}
	for _, u := range set.ICSCF {
		st := p.Core.PoolStats(u)
		s.ICSCF = append(s.ICSCF, MGCFTarget{u, st.Tried, st.Answered, st.Rejected, st.Failed})
	}
	return s
}

func sigtranStatus(g *mgcf.Signalling) *MGCFSIGTRAN {
	st := g.Status()
	out := &MGCFSIGTRAN{PointCode: st.PointCode, ISUP: g.Counters.ISUP.Load(), BadISUP: g.Counters.BadISUP.Load(),
		OtherUser: g.Counters.OtherUser.Load(), Links: []MGCFLink{}, Destinations: []MGCFDestination{}}
	for _, l := range st.Links {
		out.Links = append(out.Links, MGCFLink{Name: l.Name, Remote: l.Remote, State: l.State, ASState: l.ASState, Standby: l.Standby,
			Since: l.Since, OutStreams: l.OutStreams, LastError: l.LastError, DataIn: l.DataIn, DataOut: l.DataOut,
			Discarded: l.Discarded, ErrorsSent: l.ErrorsSent, Unavailable: append([]string{}, l.Unavailable...),
			Congested: append([]string{}, l.Congested...)})
	}
	for _, d := range st.Destinations {
		out.Destinations = append(out.Destinations, MGCFDestination(d))
	}
	out.CallMessages = g.Counters.Calls.Load()
	out.Circuits = []MGCFCircuits{}
	for _, c := range g.Circuits().Status() {
		out.Circuits = append(out.Circuits, MGCFCircuits{Name: c.Name, PointCode: c.PointCode, Circuits: c.Circuits, Idle: c.Idle,
			Busy: c.Busy, LocallyBlocked: c.LocalBlock, RemotelyBlocked: c.RemoteBlock, Resetting: c.Resetting,
			Unequipped: c.Unequipped, Reachable: c.Reachable})
	}
	return out
}

func (p MGCF) calls() []MGCFCall {
	out := []MGCFCall{}
	if p.Core == nil {
		return out
	}
	for _, c := range p.Core.Calls() {
		out = append(out, MGCFCall{ID: c.ID, Trunk: c.Trunk, FromTrunk: c.FromTrunk, From: c.From, To: c.To, CallID: c.CallID,
			Started: c.Started, Answered: when(c.Answered)})
	}
	return out
}

// Register adds the routes.
func (p MGCF) Register(a huma.API) {
	registerSettings(a, p.Settings)
	huma.Get(a, mgmt.BasePath+"/health", func(context.Context, *struct{}) (*struct{ Body Health }, error) {
		return &struct{ Body Health }{Health{"ok"}}, nil
	})
	huma.Get(a, mgmt.BasePath+"/status", func(context.Context, *struct{}) (*struct{ Body MGCFStatus }, error) {
		return &struct{ Body MGCFStatus }{p.status()}, nil
	})
	huma.Get(a, mgmt.BasePath+"/logs", func(context.Context, *struct{}) (*struct{ Body []LogLine }, error) {
		return &struct{ Body []LogLine }{logLines(p.Logs)}, nil
	}, func(o *huma.Operation) { o.Description = "The most recent log records, oldest first." })
	huma.Get(a, mgmt.BasePath+"/calls", func(context.Context, *struct{}) (*struct{ Body []MGCFCall }, error) {
		return &struct{ Body []MGCFCall }{p.calls()}, nil
	}, func(o *huma.Operation) { o.Description = "Calls in progress, through the MGCF." })
	huma.Delete(a, mgmt.BasePath+"/calls", func(_ context.Context, in *ReleaseInput) (*struct{}, error) {
		if p.Core == nil {
			return nil, huma.Error503ServiceUnavailable("not running")
		}
		if err := p.Core.Release(in.ID, "released through the API"); errors.Is(err, mgcf.ErrNoCall) {
			return nil, huma.Error404NotFound(err.Error())
		} else if err != nil {
			return nil, err
		}
		return nil, nil
	}, func(o *huma.Operation) {
		o.Description = "Releases a call: a BYE to each side once answered, else a CANCEL toward the callee and 480 to the caller."
		o.DefaultStatus = 204
	})
	huma.Get(a, mgmt.BasePath+"/circuits/{group}", func(_ context.Context, in *CircuitGroupInput) (*struct{ Body []MGCFCircuit }, error) {
		if p.Signalling == nil {
			return nil, huma.Error404NotFound("SIGTRAN is off")
		}
		l, ok := p.Signalling.Circuits().Circuits(in.Group)
		if !ok {
			return nil, huma.Error404NotFound("no such circuit group")
		}
		out := []MGCFCircuit{}
		for _, c := range l {
			out = append(out, MGCFCircuit(c))
		}
		return &struct{ Body []MGCFCircuit }{out}, nil
	}, func(o *huma.Operation) { o.Description = "The state of each circuit of a group." })
	huma.Post(a, mgmt.BasePath+"/circuits/{group}/{action}", func(_ context.Context, in *CircuitActionInput) (*struct{}, error) {
		if p.Signalling == nil {
			return nil, huma.Error404NotFound("SIGTRAN is off")
		}
		c := p.Signalling.Circuits()
		do := map[string]func(string, uint16, int) error{"block": c.Block, "unblock": c.Unblock, "reset": c.Reset}[in.Action]
		switch err := do(in.Group, in.First, in.Count); {
		case errors.Is(err, circuit.ErrNoGroup):
			return nil, huma.Error404NotFound(err.Error())
		case err != nil:
			return nil, huma.Error422UnprocessableEntity(err.Error())
		}
		return nil, nil
	}, func(o *huma.Operation) {
		o.Description = "Blocks, unblocks or resets circuits toward the far exchange (ITU-T Q.764 §2.8.2, §2.9.3): " +
			"BLO, UBL or RSC for one circuit, CGB, CGU or GRS for adjacent runs of up to 32. " +
			"The answer comes before the far end's acknowledgement; GET /circuits/{group} shows the result."
		o.DefaultStatus = 202
	})
}

// Metrics writes Prometheus text.
func (p MGCF) Metrics(w io.Writer) {
	s := p.status()
	one := func(name, kind, help, labels string, v any) {
		fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s %s\n%s%s %v\n", name, help, name, kind, name, labels, v)
	}
	one("mgcf_build_info", "gauge", "Build information.", fmt.Sprintf("{version=%q}", s.Version), 1)
	fmt.Fprintf(w, "# HELP mgcf_sip_messages_total SIP messages parsed.\n# TYPE mgcf_sip_messages_total counter\n")
	for _, side := range []struct {
		name string
		c    SIPCounters
	}{{"inside", s.Inside}, {"outside", s.Outside}} {
		fmt.Fprintf(w, "mgcf_sip_messages_total{side=%q,network=\"udp\"} %d\nmgcf_sip_messages_total{side=%q,network=\"tcp\"} %d\n",
			side.name, side.c.UDPMessages, side.name, side.c.TCPMessages)
	}
	one("mgcf_requests_total", "counter", "Requests outside a dialog, both sides.", "", s.Requests)
	one("mgcf_refused_total", "counter", "Requests answered here with an error.", "", s.Refused)
	one("mgcf_bad_isup_total", "counter", "ISUP messages from trunks that could not be read.", "", s.BadISUP)
	one("mgcf_calls", "gauge", "Calls in progress.", "", s.Calls)
	if len(s.Trunks) > 0 {
		for _, m := range []struct {
			name, kind, help string
			get              func(MGCFTrunk) uint64
		}{
			{"mgcf_trunk_in_total", "counter", "Calls from the trunk.", func(x MGCFTrunk) uint64 { return x.In }},
			{"mgcf_trunk_out_total", "counter", "Calls to the trunk.", func(x MGCFTrunk) uint64 { return x.Out }},
			{"mgcf_trunk_answered_total", "counter", "Calls answered, both ways.", func(x MGCFTrunk) uint64 { return x.Answered }},
			{"mgcf_trunk_refused_total", "counter", "Calls from the trunk refused.", func(x MGCFTrunk) uint64 { return x.Refused }},
			{"mgcf_trunk_active", "gauge", "Calls in progress on the trunk.", func(x MGCFTrunk) uint64 { return x.Active }},
		} {
			fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s %s\n", m.name, m.help, m.name, m.kind)
			for _, x := range s.Trunks {
				fmt.Fprintf(w, "%s{trunk=%q} %d\n", m.name, x.Name, m.get(x))
			}
		}
	}
	one("mgcf_rtpengine_calls", "gauge", "Calls at rtpengine.", "", s.RTPEngine.Calls)
	one("mgcf_rtpengine_failed_total", "counter", "Offers and answers rtpengine did not handle.", "", s.RTPEngine.Failed)
	one("mgcf_rtpengine_delete_failed_total", "counter", "Calls not deleted at rtpengine.", "", s.RTPEngine.DeleteFailed)
	if g := s.SIGTRAN; g != nil {
		one("mgcf_m3ua_isup_total", "counter", "ISUP messages received over M3UA.", "", g.ISUP)
		one("mgcf_m3ua_bad_isup_total", "counter", "ISUP messages over M3UA that could not be read.", "", g.BadISUP)
		fmt.Fprintf(w, "# HELP mgcf_m3ua_link_active Link is ASP-ACTIVE.\n# TYPE mgcf_m3ua_link_active gauge\n")
		for _, l := range g.Links {
			fmt.Fprintf(w, "mgcf_m3ua_link_active{link=%q} %d\n", l.Name, map[bool]int{true: 1}[l.State == "active"])
		}
		fmt.Fprintf(w, "# HELP mgcf_m3ua_data_total DATA messages.\n# TYPE mgcf_m3ua_data_total counter\n")
		for _, l := range g.Links {
			fmt.Fprintf(w, "mgcf_m3ua_data_total{link=%q,dir=\"in\"} %d\nmgcf_m3ua_data_total{link=%q,dir=\"out\"} %d\n", l.Name, l.DataIn, l.Name, l.DataOut)
		}
		fmt.Fprintf(w, "# HELP mgcf_circuits Circuits by state (a circuit may be in more than one blocking state).\n# TYPE mgcf_circuits gauge\n")
		for _, c := range g.Circuits {
			for _, x := range []struct {
				state string
				n     int
			}{{"idle", c.Idle}, {"busy", c.Busy}, {"locally_blocked", c.LocallyBlocked}, {"remotely_blocked", c.RemotelyBlocked},
				{"resetting", c.Resetting}, {"unequipped", c.Unequipped}} {
				fmt.Fprintf(w, "mgcf_circuits{group=%q,state=%q} %d\n", c.Name, x.state, x.n)
			}
		}
		fmt.Fprintf(w, "# HELP mgcf_m3ua_destination_available Point code reachable.\n# TYPE mgcf_m3ua_destination_available gauge\n")
		for _, d := range g.Destinations {
			fmt.Fprintf(w, "mgcf_m3ua_destination_available{point_code=%q} %d\n", d.PointCode, map[bool]int{true: 1}[d.Available])
		}
	}
}
