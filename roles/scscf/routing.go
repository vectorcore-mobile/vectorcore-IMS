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
// Application servers: as.go.
//
// Session state and release (§5.4.3.2 step 16, §5.4.3.3 step 11, §5.4.5):
// dialogs.go.
//
// Not yet:
// IOIs (§5.4.3.2 steps 2, 5 d), 7; §5.4.3.3 steps 4 d), 7, 7A): ioi.go.
//   - OPEN: P-Charging-Function-Addresses (§5.4.3.2 step 8): not kept from Cx.

// Local implements proxy.Router.
func (s *SCSCF) Local(u sip.URI) bool {
	if !u.IsSIP() || (u.Port != 0 && u.Port != int(s.cfg().Addr.Port())) {
		return false
	}
	if a, err := netip.ParseAddr(u.Host); err == nil {
		return a.Unmap() == s.cfg().Addr.Addr().Unmap()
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
	// A request back from an AS "contains a valid original dialog identifier".
	var ch *chain
	to, _ := sip.ParseNameAddr(m.Get("To"))
	if to.Tag() == "" && m.Method != "ACK" && m.Method != "CANCEL" {
		ch = s.chainOf(req.OwnRoute)
	}
	if ch == nil && !s.trusted(req.Src.Remote.Addr()) {
		return proxy.Decision{Reject: 403, Why: "sender is outside the trust domain"}
	}
	switch {
	case to.Tag() != "":
		return s.subsequent(req)
	case m.Method == "ACK" || m.Method == "CANCEL":
		return proxy.Decision{Reject: 481, Why: "no transaction"} // RFC 3261 §16.11: forwarded only when we have its state
	}
	// The IOIs of the request as it reached us, for its responses (ioi.go):
	// the handlers below remove them from the request.
	pcv := m.Get("P-Charging-Vector")
	orig, icid := pcvParam(pcv, "orig-ioi"), pcvParam(pcv, "icid-value")
	if ch != nil {
		// Back from an AS: our responses go to the AS, type 3.
		return s.responseIOI(s.returned(m, ch), !terminatingCase(ch.session), orig, icid, ioiType3)
	}
	own, _ := sip.ParseURI(req.OwnRoute)
	if v, o := own.Params.Get("orig"); req.OwnRoute != "" && o {
		if v == "" {
			// A bare "orig": an AS acting for a served user, directly or
			// through the I-CSCF (TS 24.229 §5.7.3, §5.3.2.1A); our
			// Service-Route entry has a value (registrar.go, serviceRoute).
			// Responses go to the AS, type 3 (§5.4.3.2 step 2 NOTE 7).
			return s.responseIOI(s.fromAS(req), true, orig, icid, ioiType3)
		}
		// §5.4.3.1 — our Service-Route entry carries "orig"; responses go to
		// the P-CSCF, type 1.
		return s.responseIOI(s.originating(req), true, orig, icid, ioiType1)
	}
	// §5.4.3.1, third case; responses go to the network that sent it, type 2.
	return s.responseIOI(s.terminating(req), false, orig, icid, ioiType2)
}

// trusted reports an address inside our trust domain.
func (s *SCSCF) trusted(a netip.Addr) bool {
	a = a.Unmap()
	for _, p := range s.cfg().Trusted {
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
	u, _ := sip.ParseURI(s.cfg().Name)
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
	served, d := s.servedFromPAI(m, req.OwnRoute) // step 1 b)
	if d == nil && served.sub == nil {
		// From a P-CSCF, through our Service-Route: the user registered here,
		// and is not held now, "e.g. due to restart" (srestore.go).
		served, d = s.originatingUnknown(m, req.OwnRoute)
	}
	if d != nil {
		return *d
	}
	// Step 2 — "remove it from any forwarded request".
	m.Set("P-Charging-Vector", withoutParams(m.Get("P-Charging-Vector"), "orig-ioi", "transit-ioi"))
	if m.Get("P-Charging-Vector") == "" {
		m.Del("P-Charging-Vector")
	}
	// Step 3 — no original dialog identifier: a new list of filters.
	ch := s.newChain(cx.OriginatingRegistered, served.id, served.sub.private, served.svc, "")
	return s.filters(m, ch, s.routeOut(ch)) // step 5
}

// returned is a request back from an AS with our original dialog identifier
// (§5.4.3.2 step 3, §5.4.3.3 step 1): the chain goes on.
func (s *SCSCF) returned(m *sip.Message, ch *chain) proxy.Decision {
	s.log.Info("request back from application server", "method", m.Method, "served", ch.served, "case", caseName(ch.session), "call_id", m.Get("Call-ID"))
	if !terminatingCase(ch.session) {
		// §5.4.3.2 step 3 — the list of filters stays, "even if the AS has
		// changed the P-Served-User header field or the P-Asserted-Identity".
		// Step 2 — a received "orig-ioi" is not forwarded.
		m.Set("P-Charging-Vector", withoutParams(m.Get("P-Charging-Vector"), "orig-ioi", "transit-ioi"))
		if m.Get("P-Charging-Vector") == "" {
			m.Del("P-Charging-Vector")
		}
		return s.filters(m, ch, s.routeOut(ch))
	}
	// §5.4.3.3 step 7A — received IOIs; ours is added by toAS or toContacts.
	m.Set("P-Charging-Vector", withoutParams(m.Get("P-Charging-Vector"), "orig-ioi", "term-ioi", "transit-ioi"))
	if m.Get("P-Charging-Vector") == "" {
		m.Del("P-Charging-Vector")
	}
	if !ch.sameTarget(m.RequestURI) {
		// Step 3 — retargeted: "decide whether to trigger the originating
		// services to be executed after retargeting"; NOTE 6 — "based on
		// information in the initial Filter Criteria": b) when a filter of the
		// served user would trigger for ORIGINATING_CDIV, a) otherwise
		// (decision 2026-12-11, left to us by the operator).
		if s.cdivTriggers(m, ch) {
			// Step 3 b) — a new list of filters for the served user, evaluated
			// as §5.4.3.2 from step 4B (4B to 4D are not built, see as.go), so
			// step 5; then steps 10 to 14 route it.
			cd := s.newChain(cx.OriginatingCDIV, ch.served, ch.private, ch.svc, "")
			cd.unreg = ch.unreg
			s.log.Info("request retargeted by application server; originating services after diversion", "served", ch.served,
				"to", m.RequestURI, "call_id", m.Get("Call-ID"))
			m.Del("P-Served-User")
			return s.filters(m, cd, s.routeOut(cd))
		}
		// Step 3 a) — no more filters; routed on the topmost Route, or the
		// Request-URI as for an originating request.
		s.log.Info("request retargeted by application server", "served", ch.served, "to", m.RequestURI, "call_id", m.Get("Call-ID"))
		return s.routeOut(ch)(m)
	}
	return s.filters(m, ch, s.deliver(ch))
}

// routeOut returns §5.4.3.2 steps 10 to 14A: where a request goes that no
// (further) AS takes.
func (s *SCSCF) routeOut(ch *chain) func(*sip.Message) proxy.Decision {
	return func(m *sip.Message) proxy.Decision { return s.out(m, ch) }
}

func (s *SCSCF) out(m *sip.Message, ch *chain) proxy.Decision {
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
	// Step 7 — not to an AS: a type 2 "orig-ioi" of our network.
	s.requestIOI(m, ioiType2)
	nu, _ := sip.ParseURI(dest.uri)
	if !s.cfg().Routing.home(nu.Host) || dest.next != s.cfg().Routing.ICSCF {
		// Steps 10 and 14 — leaving our network: no access network details.
		m.Del("P-Access-Network-Info")
		m.Set("P-Charging-Vector", withoutParams(m.Get("P-Charging-Vector"), "access-network-charging-info"))
		if m.Get("P-Charging-Vector") == "" {
			m.Del("P-Charging-Vector")
		}
	}
	if dest.next != s.cfg().Routing.DefaultRoute || dest.next == "" {
		// Step 14A — not to an AS, nor to the default route ("a BGCF or any
		// other appropriate entity").
		m.Del("P-Served-User")
	}
	if routes, _ := m.List("Route"); len(routes) > 0 {
		// Step 11 — a Route left by an AS is followed; the Request-URI is
		// still translated (step 10).
		dest.next = ""
	}
	s.log.Info("originating request routed", "method", m.Method, "served", ch.served, "to", dest.uri, "next", dest.next, "how", dest.how, "call_id", m.Get("Call-ID"))
	rr := ""
	if m.Method == "SUBSCRIBE" {
		// Step 13 b) — "based on operator policy". OPEN: not decided; a
		// SUBSCRIBE is not record-routed (NOTE 19: persistent subscriptions
		// would hold the S-CSCF).
		rr = ""
	} else if dialogCreating(m.Method) {
		rr = s.leg(ch)
	}
	return proxy.Decision{Hops: s.hops(m, dest.next), RecordRoute: rr, OnResponse: s.track(m, ch, rr)}
}

// served is the served user of a request, found while the subscriber was locked.
type served struct {
	id  string // the identity, as the HSS gave it
	sub *subscriber
	svc *service
}

// servedFromPAI is §5.4.3.2 step 1 b) and step 9. own is our Route entry
// the request came with (our Service-Route): it names the registration, so
// it picks the user among several sharing the identity (TS 24.229
// §5.4.1.2.2F c) NOTE 2; as for SUBSCRIBE, §5.4.2.1.1 4) a)).
func (s *SCSCF) servedFromPAI(m *sip.Message, own string) (served, *proxy.Decision) {
	list, _ := m.List("P-Asserted-Identity")
	var out served
	for _, v := range list {
		n, err := sip.ParseNameAddr(v)
		if err != nil {
			continue
		}
		c := canonical(n.URI)
		private := s.originOf(c, own)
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
				keep = append(keep, nameAddr(n.Display, "sip:"+num+"@"+s.cfg().Routing.HomeDomains[0]+";user=phone"))
			}
		}
		m.SetList("P-Asserted-Identity", keep)
		s.release(sub)
		return out, nil
	}
	// None is a registered user here: out.sub is nil; the caller decides.
	return out, nil
}

// liveOf returns, of the private identities registered with c, the first
// with a contact bound to it, else the first. Its user is the served user for
// the filters (the service profile is the public identity's, the same for
// every user sharing it); toContacts reaches the contacts of all.
func (s *SCSCF) liveOf(c string) string {
	list := s.privatesOf(c)
	if len(list) < 2 {
		return s.privateOf(c)
	}
	for _, p := range list {
		sub := s.subscriber(p)
		_, _, live := sub.identity(c)
		s.release(sub)
		if live {
			return p
		}
	}
	return list[0]
}

// originOf returns, of the private identities registered with c, the one
// whose registration has the Service-Route own; else the first.
func (s *SCSCF) originOf(c, own string) string {
	list := s.privatesOf(c)
	if len(list) < 2 || own == "" {
		return s.privateOf(c)
	}
	for _, p := range list {
		sub := s.subscriber(p)
		found := false
		for _, r := range sub.regs {
			found = found || sameRoute(r.route, own)
		}
		s.release(sub)
		if found {
			return p
		}
	}
	return list[0]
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
		private = s.liveOf(c)
	}
	if c == "" {
		return proxy.Decision{Reject: 480, Why: "user not registered"}
	}
	if private == "" {
		// §5.4.3.3 — "destined for an unregistered served user" (unregistered.go).
		return s.terminatingUnregistered(m, c)
	}
	return s.terminatingHeld(m, c, private)
}

// terminatingHeld is §5.4.3.3 for a user registered here.
func (s *SCSCF) terminatingHeld(m *sip.Message, c, private string) proxy.Decision {
	sub := s.subscriber(private)
	id, svc, live := sub.identity(c)
	var served string
	barred := id != nil && id.Barred
	if id != nil {
		served = id.Identity
	}
	s.release(sub)
	switch {
	case id == nil:
		// The identity is no longer among the user's registrations.
		return s.terminatingUnregistered(m, c)
	case barred:
		return proxy.Decision{Reject: 404, Why: "served user is barred"} // step 1
	case !live:
		return proxy.Decision{Reject: 480, Why: "no contact registered"} // step 10 a)
	}
	// Step 7 — received IOIs go; toAS adds a type 3 "orig-ioi" (step 4 d)),
	// toContacts a type 1.
	m.Set("P-Charging-Vector", withoutParams(m.Get("P-Charging-Vector"), "orig-ioi", "term-ioi", "transit-ioi"))
	if m.Get("P-Charging-Vector") == "" {
		m.Del("P-Charging-Vector")
	}
	// Step 1 saves the Request-URI; step 2A builds the list of filters.
	ch := s.newChain(cx.TerminatingRegistered, served, private, svc, m.RequestURI)
	return s.filters(m, ch, s.deliver(ch)) // step 4
}

// deliver returns §5.4.3.3 steps 8 to 14: the request goes to the served
// user's contacts once no (further) AS takes it.
func (s *SCSCF) deliver(ch *chain) func(*sip.Message) proxy.Decision {
	if ch.session == cx.TerminatingUnregistered {
		// §5.4.3.3, unregistered served user, item 3 — "In case that no more
		// AS needs to be contacted ... may be a 480".
		return func(*sip.Message) proxy.Decision {
			return proxy.Decision{Reject: 480, Why: "user not registered; no application server took the request"}
		}
	}
	return func(m *sip.Message) proxy.Decision { return s.toContacts(m, ch) }
}

func (s *SCSCF) toContacts(m *sip.Message, ch *chain) proxy.Decision {
	// §5.4.3.3 — "include a type 1 "orig-ioi" header field parameter if next
	// hop is not an AS" (after step 7 and step 7A).
	s.requestIOI(m, ioiType1)
	c := canonical(ch.ruri)
	type route struct {
		contact string
		path    []string
		q       float64
		pcscf   string // pcscfKey of path
		ics     bool   // registered with +g.3gpp.ics="server"
		private string // the user whose contact it is
		imsi    string // from that user's profile, if valid
	}
	var routes []route
	// Step 8 — the contacts of every user registered with the identity
	// (TS 23.228 §5.2.1 items 10, 12), the served user's first.
	users := s.privatesOf(c)
	if i := slices.Index(users, ch.private); i > 0 {
		users = append([]string{ch.private}, slices.Delete(slices.Clone(users), i, i+1)...)
	}
	for _, p := range users {
		sub := s.subscriber(p)
		id, _, live := sub.identity(c)
		if id != nil && !id.Barred && live {
			for _, r := range sub.regs {
				if !slices.ContainsFunc(r.services, func(x service) bool { return containsID(x, c) }) {
					continue
				}
				imsi := ""
				if r.profile != nil && validIMSI(r.profile.IMSI) {
					imsi = r.profile.IMSI
				}
				for _, b := range r.bindings {
					ics := false
					for _, p := range b.contact.Params {
						ics = ics || strings.EqualFold(p.Name, "+g.3gpp.ics") && strings.EqualFold(strings.Trim(p.Value, `"`), "server")
					}
					routes = append(routes, route{b.contact.URI, append([]string(nil), b.path...), b.q, pcscfKey(b.path), ics, p, imsi})
				}
			}
		}
		s.release(sub)
	}
	if len(routes) == 0 {
		return proxy.Decision{Reject: 480, Why: "no contact registered"} // step 10 a)
	}
	method := s.cfg().Restoration.Method
	if method == RestoreHSS {
		// Step 13E — a P-CSCF not reachable: 480 and restoration. TS 23.380
		// §5.4.2.2.1 — it is not contacted again until it sends a request.
		var up []route
		for _, r := range routes {
			if !s.isDown(r.pcscf) {
				up = append(up, r)
			}
		}
		if len(up) == 0 {
			done := map[string]bool{}
			for _, r := range routes {
				if k := r.private + "\x00" + r.pcscf; !done[k] {
					done[k] = true
					go s.restore(r.private, c, r.pcscf)
				}
			}
			return proxy.Decision{Reject: 480, Why: "P-CSCF not reachable; restoration started"}
		}
		routes = up
	}
	m.Del("P-User-Database") // step 13A
	m.Del("P-Served-User")
	m.Set("P-Called-Party-ID", "<"+m.RequestURI+">") // step 10 c)
	// Step 10 a) — several contacts: fork or perform sequential search "based
	// on the relative preference indicated by the qvalue parameter ... as
	// described in RFC 3261": RFC 3261 §16.6 — highest q first, equal q in
	// parallel (decided 2026-12-12: forking is how several contacts are
	// reached; no setting). Without q values the choice is local: all in
	// parallel. RFC 3841 caller preferences are not applied (step 9 "if
	// necessary").
	slices.SortStableFunc(routes, func(a, b route) int {
		switch {
		case a.q > b.q:
			return -1
		case a.q < b.q:
			return 1
		}
		return 0
	})
	if noFork(m) {
		// Step 10 a) — "no-fork": the contact with the highest q; without q
		// values, decided locally: the first registered of those.
		routes = routes[:1]
	}
	var hops []proxy.Hop // every hop, for restoration
	var targets []proxy.Target
	waveOf := make([]int, len(routes)) // by route
	wave := 0
	for i, r := range routes {
		if i > 0 && r.q != routes[i-1].q {
			wave++ // RFC 3261 §16.6 — the next q value is tried after
		}
		waveOf[i] = wave
		path := r.path
		if method == RestorePCRF && s.isDown(r.pcscf) {
			// Step 13G — Route set to the alternative P-CSCF only.
			path = []string{"<" + s.cfg().Restoration.Alternative + ">"}
		}
		h := s.contactHops(r.contact, path) // step 10 b), d)
		if method == RestoreHSS {
			for i := range h {
				h[i].Wait = s.cfg().Restoration.Wait // after step 14, b)
			}
		}
		if method == RestorePCRF && r.imsi != "" {
			// Step 13F — the IMSI from the user profile, as a quoted string
			// (table 7.2.11-1): each contact's own user's.
			for i := range h {
				h[i].Edit = restorationInfo(r.imsi)
			}
		}
		if len(h) > 0 {
			targets = append(targets, proxy.Target{Hops: h, Wave: wave})
		}
		hops = append(hops, h...)
	}
	if len(targets) == 0 {
		return proxy.Decision{Reject: 480, Why: "no address for any contact"}
	}
	s.log.Info("terminating request routed", "method", m.Method, "served", c, "contacts", len(routes), "call_id", m.Get("Call-ID"))
	rr := ""
	if dialogCreating(m.Method) {
		rr = s.leg(ch) // step 13
	}
	// Which P-CSCF failed is known when every contact is behind the same one
	// (see the OPEN in restoration.go).
	same := routes[0].pcscf != ""
	for _, r := range routes {
		same = same && r.pcscf == routes[0].pcscf
	}
	var recover func(*sip.Message, bool) (*sip.Message, proxy.Decision, bool)
	if method != RestoreNone && same {
		key, ics := routes[0].pcscf, routes[0].ics
		for _, r := range routes {
			ics = ics || r.ics
		}
		var contacts []restorable
		haveIMSI := true
		for i, r := range routes {
			contacts = append(contacts, restorable{r.contact, r.private, r.imsi, waveOf[i]})
			haveIMSI = haveIMSI && r.imsi != ""
		}
		recover = s.restoration(m, ch, c, key, ics, haveIMSI, hops, contacts, rr, s.track(m, ch, rr))
	}
	return proxy.Decision{Targets: targets, RecordRoute: rr, Recover: recover, OnResponse: s.track(m, ch, rr)}
}

// restorationInfo sets Restoration-Info (§5.4.3.3 step 13F) on a hop's copy.
func restorationInfo(imsi string) func(*sip.Message) {
	return func(m *sip.Message) { m.Set("Restoration-Info", `IMSI="`+imsi+`"`) }
}

// noFork reports a "no-fork" directive in Request-Disposition (RFC 3841 §9.1).
func noFork(m *sip.Message) bool {
	list, _ := m.List("Request-Disposition")
	return slices.ContainsFunc(list, func(d string) bool { return strings.EqualFold(strings.TrimSpace(d), "no-fork") })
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
	legs := []string{s.legOf("<" + req.OwnRoute + ">")}
	routes, _ := m.List("Route")
	for len(routes) > 0 {
		n, err := sip.ParseNameAddr(routes[0])
		u, err2 := sip.ParseURI(n.URI)
		if err != nil || err2 != nil || !s.Local(u) {
			break
		}
		legs = append(legs, s.legOf(routes[0]))
		routes = routes[1:]
	}
	reject, onResponse := s.inDialog(m, legs)
	if reject != 0 {
		return proxy.Decision{Reject: reject, Why: "session released by the S-CSCF"} // §5.4.5.1.3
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
	return proxy.Decision{Hops: s.hops(m, ""), RecordRoute: rr, OnResponse: onResponse}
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
		out = append(out, proxy.Hop{Dest: d, Timers: s.cfg().Timers, Route: route, RequestURI: ruri})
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

// maxBreadth is RFC 5393 §5.3.3: the maximum Incoming Max-Breadth, and the
// value added to a request without one; "RECOMMENDED to be 60".
const maxBreadth = 60
