package scscf

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"

	"vectorcore-ims/internal/cx"
	"vectorcore-ims/internal/proxy"
	"vectorcore-ims/internal/sip"
)

// Requests other than REGISTER and reg event SUBSCRIBE: TS 24.229 §5.4.3.
//
// Not yet (step 1 of routing has no application servers):
//   - OPEN: §5.4.3.2 step 5, §5.4.3.3 step 4 — forwarding to an AS with an
//     original dialog identifier (§5.4.3.4); a request an iFC matches is refused.
//   - OPEN: §5.4.3.2 step 16, §5.4.3.3 step 11 — no state is kept on dialogs,
//     so the S-CSCF cannot release a session itself.
//   - OPEN: type 1 and type 2 "orig-ioi"/"term-ioi" (§5.4.3.2 step 7,
//     §5.4.3.3 step 7): no IOI value is configured; received IOIs are removed.
//   - OPEN: P-Charging-Function-Addresses (§5.4.3.2 step 8): not kept from Cx.

// Local implements proxy.Router.
func (s *SCSCF) Local(u sip.URI) bool {
	if !u.IsSIP() || (u.Port != 0 && u.Port != int(s.set.Addr.Port())) {
		return false
	}
	if a, err := netip.ParseAddr(u.Host); err == nil {
		return a.Unmap() == s.set.Addr.Addr().Unmap()
	}
	return strings.EqualFold(u.Host, s.host)
}

// Route implements proxy.Router. Every refusal is logged with its reason.
func (s *SCSCF) Route(req *proxy.Request) proxy.Decision {
	d := s.route(req)
	if d.Reject != 0 {
		s.Rejected.Add(1)
		s.log.Warn("request rejected", "code", d.Reject, "why", d.Why, "method", req.Msg.Method,
			"remote", req.Src.Remote, "ruri", req.Msg.RequestURI, "call_id", req.Msg.Get("Call-ID"))
	}
	return d
}

func (s *SCSCF) route(req *proxy.Request) proxy.Decision {
	m := req.Msg
	// §5.4.3.2, §5.4.3.3 — "received ... from a functional entity within the
	// same trust domain" (operator decision 2026-12-05: a list of addresses).
	if !s.trusted(req.Src.Remote.Addr()) {
		return proxy.Decision{Reject: 403, Why: "sender is outside the trust domain"}
	}
	to, _ := sip.ParseNameAddr(m.Get("To"))
	switch {
	case to.Tag() != "":
		return s.subsequent(req)
	case m.Method == "ACK" || m.Method == "CANCEL":
		return proxy.Decision{Reject: 481, Why: "no transaction"} // RFC 3261 §16.11: forwarded only when we have its state
	}
	own, _ := sip.ParseURI(req.OwnRoute)
	if _, orig := own.Params.Get("orig"); req.OwnRoute != "" && orig {
		return s.originating(req) // §5.4.3.1 — our Service-Route entry carries "orig"
	}
	return s.terminating(req) // §5.4.3.1, third case
}

// trusted reports an address inside our trust domain.
func (s *SCSCF) trusted(a netip.Addr) bool {
	a = a.Unmap()
	for _, p := range s.set.Trusted {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// recordRoute is our Record-Route entry (§5.4.3.2 step 13 b), §5.4.3.3 step
// 13): "its own SIP URI", with a "leg" parameter of "orig" or "term". A call
// between two of our users passes us twice; identical entries were merged
// into one by a phone (Sonim XP5800) in its route set, against RFC 3261
// §12.1.2, and the P-CSCF refused its PRACK (lab 2026-12-05,
// temp/scscf-testing/pcscf.log, call 3071028111: 400 "Route does not match
// the dialog"). Different entries leave nothing to merge.
func (s *SCSCF) recordRoute(leg string) string {
	u, _ := sip.ParseURI(s.set.Name)
	u.Params = append(u.Params, sip.Param{Name: "lr"}, sip.Param{Name: "leg", Value: leg, HasValue: true})
	return "<" + u.String() + ">"
}

// originating is §5.4.3.2 for an initial request or a standalone transaction
// from a served user.
func (s *SCSCF) originating(req *proxy.Request) proxy.Decision {
	m := req.Msg
	// Step 0 — our P-CSCF does not support the trust domain handling of
	// P-Served-User, so any received is removed.
	// OPEN: a P-CSCF that does would need a setting.
	m.Del("P-Served-User")
	served, d := s.servedFromPAI(m) // step 1 b)
	if d != nil {
		return *d
	}
	// Step 2 — "remove it from any forwarded request".
	m.Set("P-Charging-Vector", withoutParams(m.Get("P-Charging-Vector"), "orig-ioi", "transit-ioi"))
	if m.Get("P-Charging-Vector") == "" {
		m.Del("P-Charging-Vector")
	}
	// Steps 3 and 5 — an iFC that matches would send the request to an AS.
	if f := s.firstFilter(served.sub, served.svc, m, cx.OriginatingRegistered); f != "" {
		return proxy.Decision{Reject: 501, Why: "an iFC sends it to " + f + "; forwarding to an AS is not built yet"}
	}
	dest, err := s.translate(context.Background(), m.RequestURI) // step 10
	if err != nil {
		code := 404
		if !errors.Is(err, errNoRoute) {
			code = 416
		}
		// OPEN: step 10 — "an appropriate SIP response"; 404 is sent when a
		// number has no route and no default route is configured.
		return proxy.Decision{Reject: code, Why: err.Error() + " (" + dest.how + ")"}
	}
	m.RequestURI = dest.uri
	nu, _ := sip.ParseURI(dest.uri)
	if !s.set.Routing.home(nu.Host) || dest.next != s.set.Routing.ICSCF {
		// Steps 10 and 14 — leaving our network: no access network details.
		m.Del("P-Access-Network-Info")
		m.Set("P-Charging-Vector", withoutParams(m.Get("P-Charging-Vector"), "access-network-charging-info"))
		if m.Get("P-Charging-Vector") == "" {
			m.Del("P-Charging-Vector")
		}
	}
	s.log.Info("originating request routed", "method", m.Method, "served", served.id, "to", dest.uri, "next", dest.next, "how", dest.how, "call_id", m.Get("Call-ID"))
	rr := s.recordRoute("orig")
	if m.Method == "SUBSCRIBE" {
		// Step 13 b) — "based on operator policy". OPEN: not decided; a
		// SUBSCRIBE is not record-routed (NOTE 19: persistent subscriptions
		// would hold the S-CSCF).
		rr = ""
	} else if !dialogCreating(m.Method) {
		rr = ""
	}
	return proxy.Decision{Hops: s.hops(m, dest.next), RecordRoute: rr}
}

// served is the served user of a request, found while the subscriber was locked.
type served struct {
	id  string // the identity, as the HSS gave it
	sub *subscriber
	svc *service
}

// servedFromPAI is §5.4.3.2 step 1 b) and step 9.
func (s *SCSCF) servedFromPAI(m *sip.Message) (served, *proxy.Decision) {
	list, _ := m.List("P-Asserted-Identity")
	var out served
	for _, v := range list {
		n, err := sip.ParseNameAddr(v)
		if err != nil {
			continue
		}
		c := canonical(n.URI)
		private := s.privateOf(c)
		if private == "" {
			continue
		}
		sub := s.subscriber(private)
		id, svc, live := sub.identity(c)
		if id == nil {
			s.release(sub)
			continue
		}
		if id.Barred {
			s.release(sub)
			return out, &proxy.Decision{Reject: 403, Why: "served user is barred"} // step 1 b) i)
		}
		if !live {
			s.release(sub)
			continue
		}
		out = served{id: id.Identity, sub: sub, svc: svc}
		// Step 1 b) ii) — another URI that is no alias of the served user is
		// removed (local policy; the clause allows that or a 403). Step 9 —
		// add the alias of the other scheme.
		var keep []string
		has := map[string]bool{}
		for _, w := range list {
			wn, err := sip.ParseNameAddr(w)
			if err != nil {
				continue
			}
			if wc := canonical(wn.URI); wc == c || svc.alias(id, wc) {
				keep = append(keep, w)
				has[strings.SplitN(wn.URI, ":", 2)[0]] = true
			}
		}
		if len(keep) == 1 {
			if strings.HasPrefix(c, "sip:") && !has["tel"] {
				// Step 9 a)
				if tel := svc.aliasOf(id, "tel:"); tel != nil {
					keep = append(keep, nameAddr(tel.DisplayName, tel.Identity))
				}
			} else if strings.HasPrefix(c, "tel:") && !has["sip"] {
				// Step 9 b) — "+" and the number, our home domain, user=phone.
				num := strings.TrimPrefix(c, "tel:")
				keep = append(keep, nameAddr(n.Display, "sip:"+num+"@"+s.set.Routing.HomeDomains[0]+";user=phone"))
			}
		}
		m.SetList("P-Asserted-Identity", keep)
		s.release(sub)
		return out, nil
	}
	// OPEN: §5.4.3.2 — a served user that is not registered (and not an AS
	// acting for an unregistered user, which needs step 2 of routing).
	return out, &proxy.Decision{Reject: 403, Why: "P-Asserted-Identity is not a registered user"}
}

func nameAddr(display, uri string) string {
	if display == "" {
		return "<" + uri + ">"
	}
	if !strings.HasPrefix(display, `"`) {
		display = `"` + strings.ReplaceAll(display, `"`, `\"`) + `"`
	}
	return display + " <" + uri + ">"
}

// identity returns an identity of the user's registrations in Cx form, its
// service profile, and whether its registration has a binding. Caller holds sub.mu.
func (sub *subscriber) identity(c string) (*cx.PublicIdentity, *service, bool) {
	for _, r := range sub.regs {
		for i := range r.services {
			sv := &r.services[i]
			for j := range sv.ids {
				if canonical(sv.ids[j].Identity) == c {
					return &sv.ids[j], sv, len(r.bindings) > 0
				}
			}
		}
	}
	return nil, nil, false
}

// alias reports whether an identity (Cx form) is an alias of id (TS 29.228
// Annex B.2.1 AliasIdentityGroupID; without it, every identity of the same
// service profile).
func (sv *service) alias(id *cx.PublicIdentity, c string) bool {
	for i := range sv.ids {
		x := &sv.ids[i]
		if canonical(x.Identity) == c {
			return !x.Barred && (id.AliasGroup == "" && x.AliasGroup == "" || id.AliasGroup != "" && x.AliasGroup == id.AliasGroup)
		}
	}
	return false
}

// aliasOf returns a non-barred alias of id with the given scheme prefix.
func (sv *service) aliasOf(id *cx.PublicIdentity, scheme string) *cx.PublicIdentity {
	for i := range sv.ids {
		x := &sv.ids[i]
		if strings.HasPrefix(x.Identity, scheme) && sv.alias(id, canonical(x.Identity)) {
			return x
		}
	}
	return nil
}

// firstFilter returns the AS of the first iFC that matches, or "". A nil
// service matches nothing. Caller need not hold sub.mu: services do not change.
func (s *SCSCF) firstFilter(_ *subscriber, sv *service, m *sip.Message, session int) string {
	if sv == nil {
		return ""
	}
	t := trigger{m: m, session: session}
	for _, f := range sv.filters {
		if f.registered() && f.matches(t) {
			return f.Server.Name
		}
	}
	return ""
}

// terminating is §5.4.3.3 for an initial request or a standalone transaction
// to a served user.
func (s *SCSCF) terminating(req *proxy.Request) proxy.Decision {
	m := req.Msg
	u, err := sip.ParseURI(m.RequestURI)
	c := ""
	if err == nil {
		c = publicIdentity(u) // step 1 — the served user is the Request-URI
	}
	private := ""
	if c != "" {
		private = s.privateOf(c)
	}
	if private == "" {
		// §5.4.3.3, unregistered user, item 3) — "In case that no more AS needs
		// to be contacted ... 480". OPEN: the profile of an unregistered user
		// is not fetched (Cx SAR UNREGISTERED_USER), so its
		// TERMINATING_UNREGISTERED filters are not run.
		return proxy.Decision{Reject: 480, Why: "user not registered"}
	}
	sub := s.subscriber(private)
	id, svc, live := sub.identity(c)
	var targets []*binding
	if id != nil && !id.Barred && live {
		for _, r := range sub.regs {
			if slices.ContainsFunc(r.services, func(x service) bool { return containsID(x, c) }) {
				targets = append(targets, r.bindings...)
			}
		}
	}
	// Copy what is needed while locked.
	type route struct {
		contact string
		path    []string
		q       float64
	}
	var routes []route
	for _, b := range targets {
		routes = append(routes, route{b.contact.URI, append([]string(nil), b.path...), b.q})
	}
	barred := id != nil && id.Barred
	s.release(sub)
	switch {
	case id == nil:
		return proxy.Decision{Reject: 480, Why: "user not registered"}
	case barred:
		return proxy.Decision{Reject: 404, Why: "served user is barred"} // step 1
	case len(routes) == 0:
		return proxy.Decision{Reject: 480, Why: "no contact registered"} // step 10 a)
	}
	if f := s.firstFilter(nil, svc, m, cx.TerminatingRegistered); f != "" {
		return proxy.Decision{Reject: 501, Why: "an iFC sends it to " + f + "; forwarding to an AS is not built yet"}
	}
	// Step 7 — no type 1 "orig-ioi" yet (see the OPEN above); received IOIs go.
	m.Set("P-Charging-Vector", withoutParams(m.Get("P-Charging-Vector"), "orig-ioi", "term-ioi", "transit-ioi"))
	if m.Get("P-Charging-Vector") == "" {
		m.Del("P-Charging-Vector")
	}
	m.Del("P-User-Database") // step 13A
	m.Del("P-Served-User")
	m.Set("P-Called-Party-ID", "<"+m.RequestURI+">") // step 10 c)
	// Step 10 a) — several contacts: "the S-CSCF shall decide locally whether
	// to fork or perform sequential search". Sequential search, highest q
	// first (RFC 3261 §16.6; RFC 3841 is not applied: step 9 "if necessary").
	// OPEN: parallel forking needs a forking proxy core.
	slices.SortStableFunc(routes, func(a, b route) int {
		switch {
		case a.q > b.q:
			return -1
		case a.q < b.q:
			return 1
		}
		return 0
	})
	var hops []proxy.Hop
	for _, r := range routes {
		hops = append(hops, s.contactHops(r.contact, r.path)...) // step 10 b), d)
	}
	if len(hops) == 0 {
		return proxy.Decision{Reject: 480, Why: "no address for any contact"}
	}
	s.log.Info("terminating request routed", "method", m.Method, "served", c, "contacts", len(routes), "call_id", m.Get("Call-ID"))
	rr := ""
	if dialogCreating(m.Method) {
		rr = s.recordRoute("term") // step 13
	}
	return proxy.Decision{Hops: hops, RecordRoute: rr,
		// Sequential search: a failure from one contact tries the next
		// (RFC 3261 §16.7 item 6 — not after a 6xx).
		TryNext: func(code int) bool { return code >= 300 && code < 600 }}
}

func containsID(sv service, c string) bool {
	for _, id := range sv.ids {
		if canonical(id.Identity) == c {
			return true
		}
	}
	return false
}

// subsequent is a request inside a dialog (§5.4.3.2 and §5.4.3.3, last
// paragraphs): routed on the topmost Route, our own entries removed.
func (s *SCSCF) subsequent(req *proxy.Request) proxy.Decision {
	m := req.Msg
	if req.OwnRoute == "" {
		// Not routed through us: we are no relay for others' dialogs, and no
		// dialog of ours (other than reg event, answered before) exists.
		u, _ := sip.ParseURI(m.RequestURI)
		if s.Local(u) {
			return proxy.Decision{Reject: 481, Why: "no such dialog"}
		}
		return proxy.Decision{Reject: 403, Why: "request in a dialog that is not routed through us"}
	}
	// We record-route twice when one request passes as originating and then
	// as terminating; the second entry is ours too.
	routes, _ := m.List("Route")
	for len(routes) > 0 {
		n, err := sip.ParseNameAddr(routes[0])
		u, err2 := sip.ParseURI(n.URI)
		if err != nil || err2 != nil || !s.Local(u) {
			break
		}
		routes = routes[1:]
	}
	m.SetList("Route", routes)
	if len(routes) == 0 {
		m.Del("Route")
	}
	rr := ""
	if targetRefresh(m.Method) {
		// §5.4.3.2 target refresh step 2 — our entry as recorded for this dialog.
		rr = "<" + req.OwnRoute + ">"
	}
	return proxy.Decision{Hops: s.hops(m, ""), RecordRoute: rr}
}

// hops returns the addresses to try. next, if set, is put ahead in Route and
// resolved (loose routing, RFC 3261 §16.6 item 7); otherwise the topmost
// Route, or the Request-URI, is resolved (RFC 3263).
func (s *SCSCF) hops(m *sip.Message, next string) []proxy.Hop {
	routes, _ := m.List("Route")
	var route []string
	target := m.RequestURI
	switch {
	case next != "":
		u, _ := sip.ParseURI(next)
		if _, lr := u.Params.Get("lr"); !lr {
			u.Params = append(u.Params, sip.Param{Name: "lr"})
		}
		route = append([]string{"<" + u.String() + ">"}, routes...)
		target = next
	case len(routes) > 0:
		if n, err := sip.ParseNameAddr(routes[0]); err == nil {
			target = n.URI
		}
	}
	return s.hopsTo(target, route, "")
}

// contactHops is the hop of one registered contact: Request-URI from the
// contact, Route from the Path (§5.4.3.3 step 10 b), d)).
func (s *SCSCF) contactHops(contact string, path []string) []proxy.Hop {
	target := contact
	if len(path) > 0 {
		if n, err := sip.ParseNameAddr(path[0]); err == nil {
			target = n.URI
		}
	}
	if path == nil {
		path = []string{}
	}
	return s.hopsTo(target, path, contact)
}

func (s *SCSCF) hopsTo(target string, route []string, ruri string) []proxy.Hop {
	u, err := sip.ParseURI(target)
	if err != nil || !u.IsSIP() {
		return nil
	}
	var out []proxy.Hop
	for _, d := range s.resolve(u) {
		out = append(out, proxy.Hop{Dest: d, Timers: s.set.Timers, Route: route, RequestURI: ruri})
	}
	return out
}

// dialogCreating: RFC 3261 §12 INVITE, RFC 6665 SUBSCRIBE, RFC 3515 REFER.
func dialogCreating(method string) bool {
	return method == "INVITE" || method == "SUBSCRIBE" || method == "REFER"
}

// targetRefresh: RFC 3261 §12.2 re-INVITE, RFC 3311 UPDATE, RFC 6665 §4.1.2,
// §4.2.2 SUBSCRIBE and NOTIFY.
func targetRefresh(method string) bool {
	return method == "INVITE" || method == "UPDATE" || method == "SUBSCRIBE" || method == "NOTIFY"
}

// withoutParams removes parameters from a header value of the form
// value;param;param (P-Charging-Vector: RFC 7315 §5.6).
func withoutParams(v string, names ...string) string {
	if v == "" {
		return ""
	}
	var keep []string
	for _, p := range strings.Split(v, ";") {
		n, _, _ := strings.Cut(strings.TrimSpace(p), "=")
		if !slices.ContainsFunc(names, func(x string) bool { return strings.EqualFold(x, strings.TrimSpace(n)) }) {
			keep = append(keep, strings.TrimSpace(p))
		}
	}
	return strings.Join(keep, ";")
}
