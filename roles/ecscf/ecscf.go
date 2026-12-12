// Package ecscf is the E-CSCF: it routes emergency requests to a PSAP
// (TS 24.229 §5.11), chosen from local configuration by the emergency
// service URN, and stays in the path of the calls so that it can release
// them.
//
// Built: §5.11.1 (PSAP in the IM CN subsystem, another network or the PSTN)
// and §5.11.2 steps 1A to 6, 8 to 10, 12 and 13, the 403 for requests that
// are not emergency requests, the charging rules and the P-Asserted-Identity
// of responses. Also what 911 service providers ask of the network that
// hands them calls (ref: Motorola VESTA Router i3 SIP and Basic SIP OSP
// interface specifications v3.0): OPTIONS answered and sent as a heartbeat,
// 302 followed, RFC 7852 additional data, urn:service:sos only.
//
// Not built:
//   - OPEN: §5.11.2 step 1 — the EATF (emergency session transfer, SRVCC).
//   - §5.11.2 step 1D, §5.11.3 — an LRF, when emergency.lrf.enabled (lrf.go);
//     otherwise the PSAP comes from local configuration only.
//   - OPEN: §5.11.2 steps 5, 5A, 6 — the PSAP is chosen by service URN only,
//     not by location. The location (PIDF-LO, P-Access-Network-Info,
//     Geolocation) is passed on unchanged. A national 911 service provider
//     routes by location itself.
//   - OPEN: §5.11.2 step 11 — the non-dialable callback number of
//     ANSI/J-STD-036-B. Its format could not be checked against the standard,
//     so a request without P-Asserted-Identity goes on without one.
//   - OPEN: §5.11.1 — privacy: operator policy (2026-12-06, US) does not
//     allow suppressing identity or location towards a PSAP, so the privacy
//     service is not applied. A country that allows it needs it built.
//   - OPEN: §5.11.1 "logme", Response-Source; §5.11.2 "fe-addr"; RFC 4028
//     session timer required by us; §5.11.4 subscriptions; §5.11.5 current
//     location discovery.
package ecscf

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"vectorcore-ims/internal/multipart"
	"vectorcore-ims/internal/proxy"
	"vectorcore-ims/internal/resolve"
	"vectorcore-ims/internal/sip"
	"vectorcore-ims/internal/transport"
	"vectorcore-ims/internal/txn"
)

// Counters are totals since start.
type Counters struct {
	Emergency atomic.Uint64 // emergency requests routed to a PSAP
	Answered  atomic.Uint64 // emergency calls answered (2xx to INVITE)
	Rejected  atomic.Uint64 // requests answered here with an error
	Failed    atomic.Uint64 // emergency requests no PSAP accepted
	Released  atomic.Uint64 // calls released through the API
	Redirects atomic.Uint64 // 3xx from a PSAP side followed
	// §5.11.3: requests sent to the LRF, 3xx from it used, and requests
	// that went to the default routes instead (no LRF answer, or no usable 3xx).
	LRFQueries, LRFRedirects, LRFFallbacks atomic.Uint64
}

// sender sends our own requests (the BYEs of a release). *txn.Layer
// implements it.
type sender interface {
	Via(d transport.Dest, branch string) sip.Via
	Send(req *sip.Message, dest transport.Dest, timers txn.Timers, cb txn.Callbacks) (*txn.Client, error)
}

// ECSCF implements proxy.Router.
type ECSCF struct {
	Counters
	cur   atomic.Pointer[live] // replaced whole by Apply
	dns   resolve.DNS
	log   *slog.Logger
	layer sender

	mu      sync.Mutex
	dialogs map[string]*dialog
	data    map[string]*blocks // RFC 7852 blocks by reference
	beats   map[string]*Beat   // heartbeat state by first-hop URI
}

// New creates an E-CSCF. Attach must be called before a call is released.
func New(set Settings, dns resolve.DNS, log *slog.Logger) (*ECSCF, error) {
	if err := set.Validate(); err != nil {
		return nil, err
	}
	if dns == nil {
		return nil, errors.New("ecscf: a DNS client is required")
	}
	e := &ECSCF{dns: dns, log: log, dialogs: map[string]*dialog{}, data: map[string]*blocks{}, beats: map[string]*Beat{}}
	return e, e.Apply(set)
}

// live is the settings in use and what is made from them.
type live struct {
	set     Settings
	trusted []netip.Prefix
}

func (e *ECSCF) cfg() *Settings { return &e.cur.Load().set }

// Apply puts new settings in use, for requests that arrive from now on;
// calls already up keep what they were set up with.
func (e *ECSCF) Apply(set Settings) error {
	if err := set.Validate(); err != nil {
		return err
	}
	l := &live{set: set}
	for _, p := range set.Trusted {
		l.trusted = append(l.trusted, p.Masked())
	}
	e.cur.Store(l)
	return nil
}

// Attach gives the E-CSCF the transaction layer it sends its own requests with.
func (e *ECSCF) Attach(l *txn.Layer) { e.layer = l }

// Settings returns the settings in use.
func (e *ECSCF) Settings() Settings { return *e.cfg() }

func (e *ECSCF) isTrusted(a netip.Addr) bool {
	a = a.Unmap()
	for _, p := range e.cur.Load().trusted {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// Local implements proxy.Router: our host name or address, on our port or none.
func (e *ECSCF) Local(u sip.URI) bool {
	if !u.IsSIP() || (u.Port != 0 && u.Port != int(e.cfg().Addr.Port())) {
		return false
	}
	if a, err := netip.ParseAddr(u.Host); err == nil {
		return a.Unmap() == e.cfg().Addr.Addr().Unmap()
	}
	return strings.EqualFold(u.Host, e.cfg().Host)
}

// recordRoute is step 9: our own SIP URI.
func (e *ECSCF) recordRoute() string {
	return "<sip:" + e.cfg().Host + ":" + strconv.Itoa(int(e.cfg().Addr.Port())) + ";lr>"
}

// Route implements proxy.Router.
func (e *ECSCF) Route(req *proxy.Request) proxy.Decision {
	d := e.route(req)
	if d.Reject >= 300 {
		e.Rejected.Add(1)
		e.log.Warn("request rejected", "code", d.Reject, "why", d.Why, "method", req.Msg.Method,
			"remote", req.Src.Remote, "call_id", req.Msg.Get("Call-ID"))
	}
	return d
}

func (e *ECSCF) route(req *proxy.Request) proxy.Decision {
	m := req.Msg
	if !e.isTrusted(req.Src.Remote.Addr()) {
		// Only the P-CSCFs, S-CSCFs, ASs and IBCFs that send emergency
		// requests (§5.11.2 step 1 a)) and the PSAP side of the calls send to
		// us: anything else could use the E-CSCF to reach a PSAP.
		return proxy.Decision{Reject: 403, Why: "untrusted source"}
	}
	if inDialog(m) {
		return e.subsequent(m)
	}
	if u, err := sip.ParseURI(m.RequestURI); m.Method == "OPTIONS" && err == nil && e.Local(u) {
		return e.options()
	}
	urn, ok := e.match(m.RequestURI)
	if !ok {
		// §5.11.2 — not an emergency service URN or emergency number: 403.
		return proxy.Decision{Reject: 403, Why: "not an emergency request"}
	}
	return e.initial(m, urn)
}

// options answers an OPTIONS addressed to us (RFC 3261 §11.2), the
// heartbeat 911 service providers send (ref: VESTA Router OSP interface
// specification v3.0, assumption 12: "by both sending and responding to
// these SIP OPTIONS").
func (e *ECSCF) options() proxy.Decision {
	return proxy.Decision{Reject: 200, Why: "OPTIONS", OnResponse: func(r *sip.Message, local bool) {
		if local {
			// §11.2 — Allow, Accept and Supported SHOULD be present. A proxy
			// passes any method on; these are the ones of an emergency call.
			r.Set("Allow", "INVITE, ACK, CANCEL, BYE, OPTIONS, UPDATE, PRACK, INFO, MESSAGE")
			r.Set("Accept", "application/sdp, application/pidf+xml, multipart/mixed")
		}
	}}
}

// initial is §5.11.2 for an initial request for a dialog, a standalone
// transaction or an unknown method. Step 1A, our own Route entry, was
// removed by the proxy (RFC 3261 §16.4).
func (e *ECSCF) initial(m *sip.Message, urn string) proxy.Decision {
	pcv := m.Get("P-Charging-Vector")
	icid := pcvParam(pcv, "icid-value")
	if icid == "" {
		// Step 1B — TS 32.260 §5.1.2.2: unique; how is left to us.
		icid = newICID()
		pcv = "icid-value=" + icid
		m.Set("P-Charging-Vector", pcv)
	}
	origIOI := pcvParam(pcv, "orig-ioi") // step 1C
	e.callType(m)                        // step 12
	e.addData(m)
	targets := e.targets(urn)
	rest, _ := m.List("Route")
	var hops []proxy.Hop
	for _, t := range targets {
		hops = append(hops, e.hops(t, m.RequestURI, rest, pcv)...)
	}
	if len(hops) == 0 {
		e.Failed.Add(1)
		e.log.Error("no PSAP address found", "urn", urn, "call_id", m.Get("Call-ID"))
		return proxy.Decision{Reject: 500, Why: "no PSAP address found"}
	}
	e.Emergency.Add(1)
	e.log.Info("emergency request", "method", m.Method, "urn", urn, "psap", targets[0].String(), "call_id", m.Get("Call-ID"))
	var call *callStart
	if m.Method == "INVITE" {
		call = &callStart{req: m.Clone(), urn: urn, icid: icid, origIOI: origIOI}
	}
	d := proxy.Decision{
		Hops:        hops,
		RecordRoute: e.recordRoute(), // step 9
		// §5.11.3, used here for the PSAPs of local configuration too (local
		// policy): no response in time, or 4xx-5xx: the next PSAP. A 6xx ends
		// the request (RFC 3261 §16.7 item 5).
		TryNext: func(code int) bool { return code >= 400 && code < 600 },
		OnResponse: func(r *sip.Message, local bool) {
			if local {
				if r.StatusCode >= 300 {
					e.Failed.Add(1)
				}
				return
			}
			e.toUE(r, icid, origIOI, true)
			if call != nil && r.StatusCode >= 200 && r.StatusCode < 300 {
				e.dialogUp(call, r) // step 10
			}
		},
	}
	d.Recover = e.redirect(m.Clone(), d, rest, 0, map[string]bool{})
	if e.cfg().LRF.Enabled {
		return e.lrfFirst(m, d, rest, pcv) // step 1D
	}
	return d
}

// redirect follows a 3xx from the PSAP side (RFC 3261 §16.5: a proxy may
// recurse on the Contacts of a 3xx; 911 service providers ask for it, ref:
// VESTA Router OSP interface specification v3.0, assumption 11). As §16.6
// item 2: each Contact becomes the Request-URI of a new branch, highest
// q-value first; the Route entries under ours stay. Contacts already tried
// are skipped, so a loop of redirects ends.
//
// After a redirect the PSAPs left in the route are not tried (the proxy
// does not say which hop sent the 3xx). OPEN: whether they should be, if the
// redirected-to PSAPs fail, is a question for the 911 service provider.
//
// A 3xx from an LRF is handled by lrfFirst (§5.11.3 a)). No clause covers a
// 3xx from a PSAP; RFC 3261 retargeting is used, as the provider
// specification cites.
func (e *ECSCF) redirect(orig *sip.Message, d proxy.Decision, rest []string, depth int, tried map[string]bool) func(*sip.Message, bool) (*sip.Message, proxy.Decision, bool) {
	return func(last *sip.Message, _ bool) (*sip.Message, proxy.Decision, bool) {
		if last == nil || last.StatusCode < 300 || last.StatusCode >= 400 || depth >= e.cfg().MaxRedirects {
			return nil, proxy.Decision{}, false
		}
		type target struct{ uri string }
		var list []target
		for _, u := range contactsByQ(last) {
			// RFC 3261 §19.1.5 — headers in the URI are not used here.
			u.Headers = ""
			if !u.IsSIP() || tried[u.String()] {
				continue
			}
			list = append(list, target{u.String()})
		}
		var hops []proxy.Hop
		for _, t := range list {
			tried[t.uri] = true
			u, _ := sip.ParseURI(t.uri)
			for _, a := range e.resolve(u) {
				h := proxy.Hop{Timers: e.cfg().Timers, Route: append([]string{}, rest...), RequestURI: t.uri,
					Edit: toPSAPEdit, Wait: e.cfg().PSAPTimeout}
				h.Dest.Network, h.Dest.Addr = a.Network, a.Addr
				hops = append(hops, h)
			}
		}
		if len(hops) == 0 {
			return nil, proxy.Decision{}, false
		}
		e.Redirects.Add(1)
		e.log.Info("following redirect", "code", last.StatusCode, "to", list[0].uri, "call_id", orig.Get("Call-ID"))
		next := d
		next.Hops = hops
		next.Recover = e.redirect(orig, d, rest, depth+1, tried)
		return orig.Clone(), next, true
	}
}

// contactsByQ returns the Contact URIs of a 3xx, highest q-value first
// (RFC 3261 §16.6 item 2, §8.1.3.4), in order of appearance among equals.
// Contacts that do not parse are left out.
func contactsByQ(m *sip.Message) []sip.URI {
	type contact struct {
		u sip.URI
		q float64
	}
	var list []contact
	values, _ := m.List("Contact")
	for _, v := range values {
		n, err := sip.ParseNameAddr(v)
		if err != nil {
			continue
		}
		u, err := sip.ParseURI(n.URI)
		if err != nil {
			continue
		}
		q := 1.0
		if v, ok := n.Params.Get("q"); ok {
			if f, err := strconv.ParseFloat(v, 64); err == nil {
				q = f
			}
		}
		list = append(list, contact{u, q})
	}
	slices.SortStableFunc(list, func(a, b contact) int {
		switch {
		case a.q > b.q:
			return -1
		case a.q < b.q:
			return 1
		}
		return 0
	})
	out := make([]sip.URI, len(list))
	for i, c := range list {
		out[i] = c.u
	}
	return out
}

// toPSAPEdit is steps 2, 3 for a PSAP as next hop: the icid-value is kept
// (in the call); the charging headers do not go to the PSAP.
func toPSAPEdit(m *sip.Message) {
	m.Del("P-Charging-Vector")
	m.Del("P-Charging-Function-Addresses")
}

// targets returns the PSAPs of a service URN. A URN without a route of its
// own uses the nearest one above it: urn:service:sos.animal-control.wild
// uses sos.animal-control, then sos (RFC 5031 §3: sub-services refine the
// service above them).
func (e *ECSCF) targets(urn string) []Target {
	for {
		if t, ok := e.cfg().Routes[urn]; ok {
			return t
		}
		i := strings.LastIndexByte(urn, '.')
		if i < 0 {
			return e.cfg().Routes[urnSOS]
		}
		urn = urn[:i]
	}
}

// hops is step 6 (and 8) for one PSAP, with the charging changes of steps
// 2 to 4 for its next hop.
func (e *ECSCF) hops(t Target, requestURI string, rest []string, pcv string) []proxy.Hop {
	var route []string
	var ruri string
	toPSAP := false
	switch {
	case t.Tel != "":
		// Step 6 b) — the BGCF on top, the tel URI as Request-URI.
		route, ruri = []string{"<" + t.BGCF + ">"}, t.Tel
	case t.IBCF != "":
		// Step 8 — through an IBCF of our network.
		route = []string{"<" + t.IBCF + ">", "<" + t.PSAP + ">"}
	default:
		// Step 6 a) — the PSAP URI on top of the Route list.
		route, toPSAP = []string{"<" + t.PSAP + ">"}, true
	}
	if t.PlainURN && strings.HasPrefix(strings.ToLower(requestURI), urnSOS+".") {
		// §5.11.1 — the E-CSCF is responsible for emergency service URNs;
		// the provider takes urn:service:sos only (ref: VESTA Router i3 SIP
		// OSP interface specification v3.0: "Request URI must be
		// urn:service:sos").
		ruri = urnSOS
	}
	route = append(route, rest...)
	first, _ := sip.ParseNameAddr(route[0])
	u, _ := sip.ParseURI(first.URI) // checked by Validate
	edit := func(m *sip.Message) {
		if toPSAP {
			toPSAPEdit(m)
			return
		}
		// Step 4 — to an IBCF or BGCF: a type 2 "orig-ioi" of our network in
		// place of the received one, no "term-ioi".
		m.Set("P-Charging-Vector", withoutParams(pcv, "orig-ioi", "term-ioi")+";orig-ioi="+e.cfg().IOI)
		if t.Tel != "" {
			locationOptional(m) // step 6 b)
		}
	}
	var out []proxy.Hop
	for _, a := range e.resolve(u) {
		h := proxy.Hop{Timers: e.cfg().Timers, Route: route, RequestURI: ruri, Edit: edit, Wait: e.cfg().PSAPTimeout}
		h.Dest.Network, h.Dest.Addr = a.Network, a.Addr
		out = append(out, h)
	}
	return out
}

// locationOptional is §5.11.2 step 6 b): the "handling" parameter of the
// Content-Disposition of each application/pidf+xml body part is set to
// "optional", so that a gateway that cannot read it goes on without it
// (RFC 3204, RFC 5621). The disposition type is kept; without one it is
// "render" (RFC 3261 §20.11: the default for other bodies than session
// descriptions).
//
// OPEN: a whole body of type application/pidf+xml (not multipart) would need
// the message's own Content-Disposition; SDP then is missing, so it is left.
func locationOptional(m *sip.Message) {
	ct := m.Get("Content-Type")
	if !multipart.IsMultipart(ct) {
		return
	}
	for range 16 { // one part per round; a body has few
		b, err := multipart.Parse(ct, m.Body)
		if err != nil {
			return
		}
		i := slices.IndexFunc(b.Parts, func(p multipart.Part) bool {
			return p.ContentType() == "application/pidf+xml" && !strings.Contains(
				strings.ToLower(strings.ReplaceAll(p.Header["content-disposition"], " ", "")), ";handling=optional")
		})
		if i < 0 {
			return
		}
		v := b.Parts[i].Header["content-disposition"]
		var keep []string
		for _, x := range strings.Split(v, ";") {
			n, _, _ := strings.Cut(strings.TrimSpace(x), "=")
			if x = strings.TrimSpace(x); x != "" && !strings.EqualFold(n, "handling") {
				keep = append(keep, x)
			}
		}
		if len(keep) == 0 {
			keep = []string{"render"}
		}
		m.Body = b.SetHeader(i, "Content-Disposition", strings.Join(append(keep, "handling=optional"), ";"))
		m.Set("Content-Length", strconv.Itoa(len(m.Body)))
	}
}

// callType is step 12: "cpc" and "oli" on the telephone numbers of
// P-Asserted-Identity (§7.2A.12), when national rules ask for them. TS 24.229
// §7.2A.12.2: tel URI parameters; in a SIP URI they go with the number in
// the user part (RFC 3261 §19.1.6).
func (e *ECSCF) callType(m *sip.Message) {
	var params [][2]string
	if e.cfg().CPC {
		params = append(params, [2]string{"cpc", "emergency"})
	}
	if e.cfg().OLI != "" {
		params = append(params, [2]string{"oli", e.cfg().OLI})
	}
	if len(params) == 0 {
		return
	}
	add := func(number string) string {
		for _, p := range params {
			if !hasParam(number, p[0]) {
				number += ";" + p[0] + "=" + p[1]
			}
		}
		return number
	}
	ids, _ := m.List("P-Asserted-Identity")
	changed := false
	for i, v := range ids {
		n, err := sip.ParseNameAddr(v)
		if err != nil {
			continue
		}
		u, err := sip.ParseURI(n.URI)
		if err != nil {
			continue
		}
		switch {
		case u.Scheme == "tel":
			u.Opaque = add(u.Opaque)
		case u.IsSIP():
			if up, _ := u.Params.Get("user"); !strings.EqualFold(up, "phone") {
				continue
			}
			u.User = add(u.User)
		default:
			continue
		}
		n.URI = u.String()
		ids[i] = n.String()
		changed = true
	}
	if changed {
		m.SetList("P-Asserted-Identity", ids)
	}
}

// hasParam reports a parameter in a number with parameters ("+1555;cpc=x").
func hasParam(number, name string) bool {
	parts := strings.Split(number, ";")
	return slices.ContainsFunc(parts[1:], func(p string) bool {
		n, _, _ := strings.Cut(p, "=")
		return strings.EqualFold(n, name)
	})
}

// toUE changes a response going back towards the phone (§5.11.2): the IOIs
// and, for 1xx and 2xx, P-Asserted-Identity.
func (e *ECSCF) toUE(r *sip.Message, icid, origIOI string, identity bool) {
	got := r.Get("P-Charging-Vector")
	if term := pcvParam(got, "term-ioi"); term != "" {
		e.log.Debug("term-ioi received", "term_ioi", term, "call_id", r.Get("Call-ID"))
	}
	// Received "orig-ioi" and "term-ioi" are removed; the saved icid-value
	// may be put back. With an "orig-ioi" in the request: a type 2
	// "term-ioi" of our network and that "orig-ioi".
	v := withoutParams(got, "orig-ioi", "term-ioi")
	if pcvParam(v, "icid-value") == "" && icid != "" {
		v = strings.TrimSuffix("icid-value="+icid+";"+v, ";")
	}
	if origIOI != "" && v != "" {
		v += ";orig-ioi=" + origIOI + ";term-ioi=" + e.cfg().IOI
	}
	if v != "" {
		r.Set("P-Charging-Vector", v)
	} else {
		r.Del("P-Charging-Vector")
	}
	if identity && r.StatusCode > 100 && r.StatusCode < 300 {
		// §5.11.2 NOTE 9 — the emergency number as a tel URI.
		r.Del("P-Preferred-Identity")
		r.Del("P-Asserted-Identity")
		r.Add("P-Asserted-Identity", "<tel:"+e.cfg().AnswerNumber+">")
	}
}

// match finds the service URN of a Request-URI: an emergency service URN
// (RFC 5031 §3, top-level service type "sos"), or an emergency number in a
// tel URI or the user part of a sip URI.
//
// OPEN: §5.11.2 does not say how to read a number; as in the P-CSCF, it is
// the number without parameters and visual separators (RFC 3966 §3). A "+"
// stays: +911 is not 911.
func (e *ECSCF) match(ruri string) (string, bool) {
	u, err := sip.ParseURI(ruri)
	if err != nil {
		return "", false
	}
	var number string
	switch u.Scheme {
	case "urn":
		v := strings.ToLower(ruri) // RFC 5031 §3: labels are case-insensitive
		return v, isSOS(v)
	case "tel":
		number, _, _ = strings.Cut(u.Opaque, ";")
	case "sip", "sips":
		number, _, _ = strings.Cut(u.User, ";")
	default:
		return "", false
	}
	number = strings.Map(func(r rune) rune {
		if strings.ContainsRune("-.()", r) { // RFC 3966 §3 visual-separator
			return -1
		}
		return r
	}, number)
	urn, ok := e.cfg().Numbers[number]
	return strings.ToLower(urn), ok
}

// inDialog reports a request inside a dialog: its To has a tag (RFC 3261 §12.2).
func inDialog(m *sip.Message) bool {
	to, err := sip.ParseNameAddr(m.Get("To"))
	return err == nil && to.Tag() != ""
}

// forward sends a request on its topmost Route, or its Request-URI if it has
// none (RFC 3261 §16.6 items 6, 7; RFC 3263 §4).
func (e *ECSCF) forward(m *sip.Message) proxy.Decision {
	target := m.RequestURI
	if routes, _ := m.List("Route"); len(routes) > 0 {
		n, err := sip.ParseNameAddr(routes[0])
		if err != nil {
			return proxy.Decision{Reject: 400, Why: "bad Route"}
		}
		target = n.URI
	}
	u, err := sip.ParseURI(target)
	if err != nil || !u.IsSIP() {
		return proxy.Decision{Reject: 400, Why: "bad next hop URI"}
	}
	var hops []proxy.Hop
	for _, a := range e.resolve(u) {
		h := proxy.Hop{Timers: e.cfg().Timers}
		h.Dest.Network, h.Dest.Addr = a.Network, a.Addr
		hops = append(hops, h)
	}
	if len(hops) == 0 {
		// RFC 3261 §16.9 counts it as 503, which §16.7 item 6 turns into 500.
		return proxy.Decision{Reject: 500, Why: "next hop not found"}
	}
	return proxy.Decision{Hops: hops}
}

func (e *ECSCF) resolve(u sip.URI) []resolve.Address {
	ctx, cancel := context.WithTimeout(context.Background(), e.cfg().DNSTimeout)
	defer cancel()
	list, err := resolve.URI(ctx, e.dns, u)
	if err != nil {
		e.log.Warn("next hop not found", "host", u.Host, "err", err)
	}
	return list
}

// newICID returns a charging ID: 128 random bits (TS 32.260 §5.1.2.2).
func newICID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// pcvParam returns a parameter of a P-Charging-Vector, or "".
func pcvParam(v, name string) string {
	for _, p := range strings.Split(v, ";") {
		n, val, _ := strings.Cut(strings.TrimSpace(p), "=")
		if strings.EqualFold(strings.TrimSpace(n), name) {
			return strings.TrimSpace(val)
		}
	}
	return ""
}

// withoutParams drops parameters from a header value of ";"-separated
// parameters.
func withoutParams(v string, names ...string) string {
	var keep []string
	for _, p := range strings.Split(v, ";") {
		p = strings.TrimSpace(p)
		n, _, _ := strings.Cut(p, "=")
		if p != "" && !slices.ContainsFunc(names, func(x string) bool { return strings.EqualFold(x, strings.TrimSpace(n)) }) {
			keep = append(keep, p)
		}
	}
	return strings.Join(keep, ";")
}
