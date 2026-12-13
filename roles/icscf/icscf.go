// Package icscf is the I-CSCF: it finds the S-CSCF for a REGISTER (user
// registration status query, TS 24.229 §5.3.1) and for a request to a user
// (user location query, TS 24.229 §5.3.2), asking the HSS over Cx.
package icscf

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"

	"vectorcore-ims/internal/cx"
	"vectorcore-ims/internal/proxy"
	"vectorcore-ims/internal/resolve"
	"vectorcore-ims/internal/sip"
)

// HSS is what the I-CSCF asks the HSS. *cx.Client implements it.
type HSS interface {
	UserAuthorization(q cx.UserAuthorization) (cx.Answer, error)
	LocationInfo(public string, originating bool, typ *cx.Authorization) (cx.Answer, error)
}

// Counters are totals since start.
type Counters struct {
	Registrations atomic.Uint64 // REGISTER requests handled
	Terminating   atomic.Uint64 // requests to a user that needed a user location query
	Originating   atomic.Uint64 // requests with "orig" from an AS, for a calling user
	PassedOn      atomic.Uint64 // requests forwarded on their Route or Request-URI
	Rejected      atomic.Uint64 // requests answered here with an error
	NoSCSCF       atomic.Uint64 // no S-CSCF had the capabilities the HSS asked for
	Reselections  atomic.Uint64 // another S-CSCF selected after the assigned one failed
}

// ICSCF implements proxy.Router.
type ICSCF struct {
	Counters
	cur atomic.Pointer[live] // replaced whole by Apply
	hss HSS
	dns resolve.DNS
	log *slog.Logger
}

// live is the settings in use and what is made from them.
type live struct {
	set     Settings
	trusted []netip.Prefix
}

func (i *ICSCF) cfg() *Settings { return &i.cur.Load().set }

// New creates an I-CSCF.
func New(set Settings, hss HSS, dns resolve.DNS, log *slog.Logger) (*ICSCF, error) {
	if err := set.Validate(); err != nil {
		return nil, err
	}
	if hss == nil || dns == nil {
		return nil, errors.New("icscf: an HSS client and a DNS client are required")
	}
	i := &ICSCF{hss: hss, dns: dns, log: log}
	return i, i.Apply(set)
}

// Apply puts new settings in use, for requests that arrive from now on.
func (i *ICSCF) Apply(set Settings) error {
	if err := set.Validate(); err != nil {
		return err
	}
	l := &live{set: set}
	for _, p := range set.Trusted {
		l.trusted = append(l.trusted, p.Masked())
	}
	i.cur.Store(l)
	return nil
}

// isTrusted reports whether an address is inside our trust domain
// (Settings.Trusted).
func (i *ICSCF) isTrusted(a netip.Addr) bool {
	a = a.Unmap()
	for _, p := range i.cur.Load().trusted {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// Settings returns the settings in use.
func (i *ICSCF) Settings() Settings { return *i.cfg() }

// Local implements proxy.Router: our host name or address, on our port or none.
func (i *ICSCF) Local(u sip.URI) bool {
	if u.Port != 0 && u.Port != int(i.cfg().Addr.Port()) {
		return false
	}
	if a, err := netip.ParseAddr(u.Host); err == nil {
		return a.Unmap() == i.cfg().Addr.Addr().Unmap()
	}
	return strings.EqualFold(u.Host, i.cfg().Host)
}

// Route implements proxy.Router.
func (i *ICSCF) Route(req *proxy.Request) proxy.Decision {
	d := i.route(req)
	if d.Reject != 0 {
		i.Rejected.Add(1)
		i.log.Warn("request rejected", "code", d.Reject, "why", d.Why, "method", req.Msg.Method,
			"remote", req.Src.Remote, "call_id", req.Msg.Get("Call-ID"))
	}
	return d
}

func (i *ICSCF) route(req *proxy.Request) proxy.Decision {
	m := req.Msg
	trusted := i.isTrusted(req.Src.Remote.Addr())
	if m.Method == "REGISTER" {
		return i.register(req, trusted)
	}
	if own, err := sip.ParseURI(req.OwnRoute); err == nil {
		if _, orig := own.Params.Get("orig"); orig {
			// TS 24.229 §5.3.2.1A — from outside the trust domain: 403.
			if !trusted {
				return proxy.Decision{Reject: 403, Why: "orig request from an untrusted source"}
			}
			if !inDialog(m) {
				return i.originating(req)
			}
			// OPEN: §5.3.2.1A covers initial requests; a request inside a
			// dialog with "orig" is passed on as any other (subsequent).
		}
	}
	if !trusted {
		// TS 24.229 §5.3.2.1 (initial), §5.3.5 (subsequent): charging headers
		// from outside the trust domain are removed.
		m.Del("P-Charging-Vector")
		if !inDialog(m) {
			m.Del("P-Charging-Function-Addresses")
		}
	}
	if inDialog(m) {
		return i.subsequent(req, trusted)
	}
	// TS 24.229 §5.3.2.1 — P-Profile-Key is discarded in requests and responses.
	m.Del("P-Profile-Key")
	var d proxy.Decision
	if routes, _ := m.List("Route"); len(routes) > 0 {
		// TS 24.229 §5.3.2.1 — with more Route entries than our own, forward on
		// the topmost one.
		d = i.forward(m)
	} else {
		// TS 24.229 §5.3.2.1 — a request with only our Route, or none: the HSS
		// is asked where the user is.
		// OPEN: TS 24.229 §5.3.2.1 — "determine from the entry in the Route
		// header field whether it needs to do HSS query": no Route form that
		// skips the query is defined here, so the HSS is always asked.
		d = i.terminating(req)
	}
	d.OnResponse = func(r *sip.Message, _ bool) { r.Del("P-Profile-Key") }
	return d
}

// inDialog reports a request inside a dialog: its To has a tag (RFC 3261 §12.2).
func inDialog(m *sip.Message) bool {
	to, err := sip.ParseNameAddr(m.Get("To"))
	if err != nil {
		return false
	}
	_, ok := to.Params.Get("tag")
	return ok
}

// subsequent is TS 24.229 §5.3.5. The I-CSCF does not add Record-Route (NOTE 10
// of §5.3.2.1 makes it optional), so a request in a dialog reaches it only when
// another element routes it here.
func (i *ICSCF) subsequent(req *proxy.Request, trusted bool) proxy.Decision {
	if !trusted {
		// OPEN: we never record-route, so no dialog passes through us. Should a
		// request in a dialog from outside the trust domain be forwarded at all?
		// Refused for now, so that the I-CSCF cannot be used to reach the core.
		return proxy.Decision{Reject: 403, Why: "request in a dialog from an untrusted source"}
	}
	// OPEN: TS 24.229 §5.3.5 — insert the icid-value "populated in the initial
	// request for the dialog" when there is no P-Charging-Vector: the I-CSCF
	// keeps no dialog state, so it has none to insert.
	return i.forward(req.Msg)
}

// forward sends a request on its topmost Route, or its Request-URI if it has
// none (RFC 3261 §16.6 items 6, 7; RFC 3263 §4).
func (i *ICSCF) forward(m *sip.Message) proxy.Decision {
	i.PassedOn.Add(1)
	target := m.RequestURI
	if routes, _ := m.List("Route"); len(routes) > 0 {
		n, err := sip.ParseNameAddr(routes[0])
		if err != nil {
			return proxy.Decision{Reject: 400, Why: "bad Route"}
		}
		target = n.URI
	}
	u, err := sip.ParseURI(target)
	if err != nil {
		return proxy.Decision{Reject: 400, Why: "bad next hop URI"}
	}
	var hops []proxy.Hop
	for _, a := range i.resolve(u) {
		hops = append(hops, i.hop(a, nil))
	}
	if len(hops) == 0 {
		// No destination is handled as a transport error: RFC 3261 §16.9 counts
		// it as 503, which §16.7 item 6 turns into 500.
		return proxy.Decision{Reject: 500, Why: "next hop not found"}
	}
	return proxy.Decision{Hops: hops}
}

func (i *ICSCF) resolve(u sip.URI) []resolve.Address {
	ctx, cancel := context.WithTimeout(context.Background(), i.cfg().DNSTimeout)
	defer cancel()
	list, err := resolve.URI(ctx, i.dns, u)
	if err != nil {
		i.log.Warn("next hop not found", "host", u.Host, "err", err)
	}
	return list
}

func (i *ICSCF) hop(a resolve.Address, route []string) proxy.Hop {
	h := proxy.Hop{Timers: i.cfg().Timers, Route: route}
	h.Dest.Network, h.Dest.Addr = a.Network, a.Addr
	return h
}

// choose lists the S-CSCFs that may serve a user, best first.
//
// TS 29.228 §6.1.1.1, §6.1.4.1 — no Server-Capabilities: any S-CSCF.
// TS 29.228 §6.7 — Server-Name entries inside Server-Capabilities steer the
// user to those S-CSCFs, and the capabilities are then discarded; how to pick
// among them is left to the operator: they are tried in the order received.
// TS 24.229 §5.3.1.2 step 1, TS 29.228 §6.7 — otherwise every mandatory
// capability is needed, and the S-CSCF with the most optional ones is
// preferred; one with all of them comes first. Equal ones keep the configured
// order.
func (i *ICSCF) choose(caps *cx.Capabilities) []string {
	var out []string
	switch {
	case caps == nil:
		for _, s := range i.cfg().SCSCF {
			out = append(out, s.URI)
		}
	case len(caps.Names) > 0:
		out = append(out, caps.Names...)
	default:
		type fit struct {
			uri      string
			optional int
		}
		var fits []fit
		for _, s := range i.cfg().SCSCF {
			ok := true
			for _, c := range caps.Mandatory {
				ok = ok && slices.Contains(s.Capabilities, c)
			}
			if !ok {
				continue
			}
			f := fit{uri: s.URI}
			for _, c := range caps.Optional {
				if slices.Contains(s.Capabilities, c) {
					f.optional++
				}
			}
			fits = append(fits, f)
		}
		slices.SortStableFunc(fits, func(a, b fit) int { return b.optional - a.optional })
		for _, f := range fits {
			out = append(out, f.uri)
		}
	}
	return out
}

// noSCSCF records that no S-CSCF has the mandatory capabilities. TS 29.228
// §6.7 — "the I-CSCF shall inform the operator via the O&M subsystem": an
// error in the log and a counter.
func (i *ICSCF) noSCSCF(public string, caps *cx.Capabilities) {
	i.NoSCSCF.Add(1)
	i.log.Error("no S-CSCF has the capabilities the HSS asks for; check ims.scscf",
		"public", public, "mandatory", caps.Mandatory, "optional", caps.Optional)
}
