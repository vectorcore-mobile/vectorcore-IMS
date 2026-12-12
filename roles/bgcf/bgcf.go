// Package bgcf is the BGCF (breakout gateway control function): it chooses
// the exit for telephone numbers that the S-CSCF could not place (TS 23.228
// §4.6.4; TS 24.229 §5.6). The choice is a static route table by number
// (§5.6.2 NOTE 1: "data held internally to the BGCF").
//
// The BGCF does not Record-Route (§5.6.2 "need not"; operator decision
// 2026-12-12): it sees only the initial request of a call, and keeps no call
// state.
//
// Not built:
//   - OPEN: §5.6.2 — retrieval of number portability data (LNP). Waits for a
//     provider, whose interface decides how (ENUM, SIP redirect, TCAP); a
//     received "rn" is used for routing.
//   - OPEN: §5.6.2 — carrier routeing ("cic", RFC 4694) and "iotl" (RFC 7549).
//   - OPEN: §5.6.1 — priority (Resource-Priority), "logme", Response-Source.
//   - OPEN: §5.6.2 — "additional routeing functionality" (annex I) for local
//     numbers: they go to routing.local_numbers or are refused.
//   - OPEN: §5.6.3 — roaming loopback (+g.3gpp.home-visited), overlap
//     signalling, "fe-addr".
//   - OPEN: §4.6.4 — a SIP URI that is not a telephone number (another IMS
//     network's domain) is refused; DNS routing of domains is not built.
package bgcf

import (
	"context"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"vectorcore-ims/internal/proxy"
	"vectorcore-ims/internal/resolve"
	"vectorcore-ims/internal/sip"
)

// Counters are totals since start.
type Counters struct {
	Requests atomic.Uint64 // initial requests received
	Routed   atomic.Uint64 // sent to an exit
	Refused  atomic.Uint64 // answered here with an error
	GivenUp  atomic.Uint64 // exits given up (the next one, if any, then tried)
}

// BGCF implements proxy.Router.
type BGCF struct {
	Counters
	set atomic.Pointer[Settings] // replaced whole by Apply
	dns resolve.DNS
	log *slog.Logger

	mu    sync.Mutex
	stats map[statKey]*TargetStats
	tried map[string]uint64 // per route pattern
}

type statKey struct{ match, uri string }

// TargetStats are the counters of one exit of one route.
type TargetStats struct {
	Tried    uint64 // requests sent to it
	Answered uint64 // 2xx
	Rejected uint64 // other final responses, passed back (not a reason to try the next exit)
	Failed   uint64 // given up: no response, transport error, 408, 500, 503 or 504
	// LastFailure says why it was last given up, at LastFailureAt.
	LastFailure   string
	LastFailureAt time.Time
}

// New creates a BGCF.
func New(set Settings, dns resolve.DNS, log *slog.Logger) (*BGCF, error) {
	b := &BGCF{dns: dns, log: log, stats: map[statKey]*TargetStats{}, tried: map[string]uint64{}}
	return b, b.Apply(set)
}

// Apply puts new settings in use, for requests that arrive from now on.
func (b *BGCF) Apply(set Settings) error {
	if err := set.Validate(); err != nil {
		return err
	}
	for i, p := range set.Trusted {
		set.Trusted[i] = p.Masked()
	}
	b.set.Store(&set)
	return nil
}

// Settings returns the settings in use.
func (b *BGCF) Settings() Settings { return *b.cfg() }

func (b *BGCF) cfg() *Settings { return b.set.Load() }

// Local implements proxy.Router: our host name or address, on our port or none.
func (b *BGCF) Local(u sip.URI) bool {
	if !u.IsSIP() || (u.Port != 0 && u.Port != int(b.cfg().Addr.Port())) {
		return false
	}
	if a, err := netip.ParseAddr(u.Host); err == nil {
		return a.Unmap() == b.cfg().Addr.Addr().Unmap()
	}
	return strings.EqualFold(u.Host, b.cfg().Host)
}

func (b *BGCF) trusted(a netip.Addr) bool {
	a = a.Unmap()
	for _, p := range b.cfg().Trusted {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// Route implements proxy.Router. Every refusal is logged with its reason.
func (b *BGCF) Route(req *proxy.Request) proxy.Decision {
	d := b.route(req)
	if d.Reject != 0 {
		b.Refused.Add(1)
		b.log.Warn("request refused", "code", d.Reject, "why", d.Why, "method", req.Msg.Method,
			"remote", req.Src.Remote, "ruri", req.Msg.RequestURI, "call_id", req.Msg.Get("Call-ID"))
	}
	return d
}

func (b *BGCF) route(req *proxy.Request) proxy.Decision {
	m := req.Msg
	if !b.trusted(req.Src.Remote.Addr()) {
		// Only the S-CSCFs and E-CSCFs send to us: anyone else
		// could use the BGCF to reach the exits.
		return proxy.Decision{Reject: 403, Why: "untrusted source"}
	}
	to, _ := sip.ParseNameAddr(m.Get("To"))
	if to.Tag() != "" || m.Method == "ACK" || m.Method == "CANCEL" {
		// We never Record-Route (§5.6.2), so no request inside a dialog is
		// ours; RFC 3261 §16.11 — an ACK or CANCEL is forwarded only with
		// its transaction.
		return proxy.Decision{Reject: 481, Why: "not an initial request"}
	}
	b.Requests.Add(1)
	u, err := sip.ParseURI(m.RequestURI)
	if err != nil {
		return proxy.Decision{Reject: 400, Why: "bad Request-URI"}
	}
	n, ok := numberOf(u)
	if !ok {
		return proxy.Decision{Reject: 404, Why: "not a telephone number"}
	}
	rest, err := m.List("Route")
	if err != nil {
		return proxy.Decision{Reject: 400, Why: "bad Route"}
	}
	set := b.cfg()
	if !n.global {
		// §5.6.2 — a local number is not forwarded to another network; with
		// no "additional routeing capabilities" here it goes to an entity of
		// our network that has them, or is refused.
		if set.LocalNumbers == "" {
			return proxy.Decision{Reject: 404, Why: "local number, routing.local_numbers is empty"}
		}
		return b.decision(m, "local numbers", []Target{{URI: set.LocalNumbers}}, rest, "local")
	}
	// §5.6.2 — "The "rn" tel-URI parameter may be used by the BGCF for
	// routeing the request."
	key := n.digits
	if n.rn != "" {
		key = n.rn
	}
	for _, r := range set.Routes {
		if r.re.MatchString(key) {
			return b.decision(m, r.Match, r.Targets, rest, key)
		}
	}
	return proxy.Decision{Reject: 404, Why: "no route for " + key}
}

// decision sends the request to the exits in order. RFC 3261 §16.6 step 6:
// each exit goes on top of the Route list, above any entries left under
// ours; the Request-URI is unchanged (§5.6.2).
func (b *BGCF) decision(m *sip.Message, match string, targets []Target, rest []string, key string) proxy.Decision {
	a := &attempt{b: b, match: match, cur: -1}
	var hops []proxy.Hop
	for i, t := range targets {
		u, _ := sip.ParseURI(t.URI) // checked by Validate
		route := append([]string{"<" + t.URI + ">"}, rest...)
		if t.IBCF != "" {
			// §5.6.2 — through an IBCF of ours: it is the next hop, and
			// takes the exit from the Route entry under its own.
			u, _ = sip.ParseURI(t.IBCF)
			route = append([]string{"<" + t.IBCF + ">"}, route...)
		}
		keepServed := t.BGCF
		edit := func(m *sip.Message) {
			a.sent(i, t.URI)
			if !keepServed {
				// §5.6.2 — "If the request is not routed to a BGCF or to an
				// entity that implements the additional routeing
				// functionality, the BGCF shall remove the P-Served-User".
				m.Del("P-Served-User")
			}
		}
		for _, addr := range b.resolve(u) {
			h := proxy.Hop{Timers: b.cfg().Timers, Route: route, Edit: edit, Wait: b.cfg().TargetTimeout}
			h.Dest.Network, h.Dest.Addr = addr.Network, addr.Addr
			hops = append(hops, h)
		}
	}
	if len(hops) == 0 {
		return proxy.Decision{Reject: 500, Why: "no address for any exit of route " + match}
	}
	b.mu.Lock()
	b.tried[match]++
	b.mu.Unlock()
	b.Routed.Add(1)
	b.log.Info("routed", "number", key, "route", match, "method", m.Method, "call_id", m.Get("Call-ID"))
	return proxy.Decision{
		Hops: hops,
		// Operator decision 2026-12-12: the exit, not the number, is the
		// problem — 408, 500, 504 (and 503, always) move on; any other
		// answer (486, 404, 6xx...) goes back to the caller.
		TryNext: func(code int) bool {
			if code == 408 || code == 500 || code == 504 {
				a.failed(itoa(code))
				return true
			}
			return false
		},
		OnResponse: a.response,
	}
}

func (b *BGCF) resolve(u sip.URI) []resolve.Address {
	ctx, cancel := context.WithTimeout(context.Background(), b.cfg().DNSTimeout)
	defer cancel()
	list, err := resolve.URI(ctx, b.dns, u)
	if err != nil {
		b.log.Warn("exit not found", "host", u.Host, "err", err)
	}
	return list
}

func (b *BGCF) target(match, uri string) *TargetStats {
	k := statKey{match, uri}
	s := b.stats[k]
	if s == nil {
		s = &TargetStats{}
		b.stats[k] = s
	}
	return s
}

// attempt follows one request through its exits, for the counters: hops are
// tried one after another, so the exit last sent to is the one answering.
type attempt struct {
	b      *BGCF
	match  string
	mu     sync.Mutex
	cur    int    // index of the exit last sent to, -1 before the first
	uri    string // its URI
	marked bool   // its failure is counted
	done   bool   // a final response was counted
}

// sent is called as the request goes to exit i (for each of its addresses).
func (a *attempt) sent(i int, uri string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if i == a.cur {
		return // the next address of the same exit
	}
	if a.cur >= 0 && !a.marked {
		a.fail("no response, transport error or 503")
	}
	a.cur, a.uri, a.marked = i, uri, false
	a.b.mu.Lock()
	a.b.target(a.match, uri).Tried++
	a.b.mu.Unlock()
}

func (a *attempt) failed(why string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.fail(why)
}

// fail counts a failure of the current exit; a.mu held.
func (a *attempt) fail(why string) {
	if a.cur < 0 || a.marked {
		return
	}
	a.marked = true
	a.b.GivenUp.Add(1)
	a.b.mu.Lock()
	s := a.b.target(a.match, a.uri)
	s.Failed++
	s.LastFailure, s.LastFailureAt = why, time.Now()
	a.b.mu.Unlock()
	a.b.log.Warn("exit given up", "route", a.match, "exit", a.uri, "why", why)
}

func (a *attempt) response(m *sip.Message, local bool) {
	if m.StatusCode < 200 {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.done {
		return // a repeated 2xx
	}
	a.done = true
	switch {
	case local && m.StatusCode == 487:
		// The caller cancelled.
	case local:
		// Made here: the last exit was given up too (408 or 500, RFC 3261
		// §16.7).
		a.fail("no response, transport error or 503")
	case a.marked || a.cur < 0:
	case m.StatusCode < 300:
		a.b.mu.Lock()
		a.b.target(a.match, a.uri).Answered++
		a.b.mu.Unlock()
	default:
		a.b.mu.Lock()
		a.b.target(a.match, a.uri).Rejected++
		a.b.mu.Unlock()
	}
}

// RouteStatus is one route as loaded, with its counters.
type RouteStatus struct {
	Match   string
	Tried   uint64
	Targets []TargetStatus
}

// TargetStatus is one exit with its counters.
type TargetStatus struct {
	Target
	TargetStats
}

// Routes returns the route table in use, with the counters of each exit.
func (b *BGCF) Routes() []RouteStatus {
	set := b.cfg()
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]RouteStatus, 0, len(set.Routes)+1)
	add := func(match string, targets []Target) {
		r := RouteStatus{Match: match, Tried: b.tried[match]}
		for _, t := range targets {
			ts := TargetStatus{Target: t}
			if s := b.stats[statKey{match, t.URI}]; s != nil {
				ts.TargetStats = *s
			}
			r.Targets = append(r.Targets, ts)
		}
		out = append(out, r)
	}
	for _, r := range set.Routes {
		add(r.Match, r.Targets)
	}
	if set.LocalNumbers != "" {
		add("local numbers", []Target{{URI: set.LocalNumbers}})
	}
	return out
}
