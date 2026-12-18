package scscf

import (
	"vectorcore-ims/internal/cx"
	"vectorcore-ims/internal/proxy"
	"vectorcore-ims/internal/sip"
)

// fromAS is TS 24.229 §5.4.3.2 for an initial request an AS sends on behalf
// of a served user (TS 24.229 §5.7.3, TS 23.228 §5.6.5): our Route entry has
// a bare "orig", put there by the AS or by the I-CSCF (§5.3.2.1A). Unlike a
// request from a P-CSCF:
//   - step 0 does not apply: P-Served-User is kept, and step 1 a) takes the
//     served user from it; without it step 1 b), P-Asserted-Identity;
//   - the served user need not be registered here. If not, its profile comes
//     from the HSS (SAR UNREGISTERED_USER, as for a terminating request, and
//     kept the same way, unregistered.go) and the filters run for
//     ORIGINATING_UNREGISTERED (TS 29.228 Annex B; TS 23.218 §6.4.2). A PSI
//     that originates a request is served the same way;
//   - responses go back to the AS with type 3 IOIs (route).
//
// The trust domain was checked by route.
//
// OPEN: §5.4.3.2 step 9 — with P-Served-User, P-Asserted-Identity is left as
// the AS sent it (no alias added): the AS chose it.
// OPEN: §5.4.3.2 — when the HSS names another S-CSCF (SAR answer 5005), the
// AS gets 305 with it, as for a terminating request; no clause covers the
// originating case.
func (s *SCSCF) fromAS(req *proxy.Request) proxy.Decision {
	s.FromAS.Add(1)
	m := req.Msg
	var c string
	if v := m.Get("P-Served-User"); v != "" {
		// Step 1 a) — RFC 5502 §6: name-addr or addr-spec, with parameters.
		n, err := sip.ParseNameAddr(v)
		if err != nil {
			return proxy.Decision{Reject: 400, Why: "bad P-Served-User"}
		}
		c = canonical(n.URI)
	} else {
		// Step 1 b).
		served, d := s.servedFromPAI(m, "")
		if d != nil {
			return *d
		}
		if served.sub != nil {
			return s.fromASRegistered(m, served.id, served.sub.private, served.svc)
		}
		list, _ := m.List("P-Asserted-Identity")
		if len(list) > 0 {
			if n, err := sip.ParseNameAddr(list[0]); err == nil {
				c = canonical(n.URI)
			}
		}
	}
	if c == "" {
		// OPEN: §5.4.3.2 step 1 assumes an identity; none to serve.
		return proxy.Decision{Reject: 403, Why: "request from an application server names no served user"}
	}
	if d, ok := s.fromASHeld(m, c); ok {
		return d
	}
	return s.fromASUnregistered(m, c)
}

// fromASHeld serves a request for a user registered here; ok is false when
// there is none.
func (s *SCSCF) fromASHeld(m *sip.Message, c string) (d proxy.Decision, ok bool) {
	private := s.originOf(c, "")
	if private == "" {
		return d, false
	}
	sub := s.subscriber(private)
	id, svc, _ := sub.identity(c)
	s.release(sub)
	switch {
	case id == nil:
		return d, false
	case id.Barred:
		return proxy.Decision{Reject: 403, Why: "served user is barred"}, true // step 1 a) i)
	}
	return s.fromASRegistered(m, id.Identity, private, svc), true
}

// fromASRegistered goes on with §5.4.3.2 from step 2 for a registered served
// user.
func (s *SCSCF) fromASRegistered(m *sip.Message, served, private string, svc *service) proxy.Decision {
	s.fromASIOI(m)
	ch := s.newChain(cx.OriginatingRegistered, served, private, svc, "") // step 3
	s.log.Info("request from an application server", "served", served, "call_id", m.Get("Call-ID"))
	return s.filters(m, ch, s.routeOut(ch)) // step 5
}

// fromASUnregistered goes on for a served user not registered here: the
// profile from the HSS, then the ORIGINATING_UNREGISTERED filters, then
// steps 10 to 15 as for any originating request.
func (s *SCSCF) fromASUnregistered(m *sip.Message, c string) proxy.Decision {
	u := s.unregFor(c)
	d, got := s.loadUnreg(u, c)
	switch got {
	case unregRefused:
		return d
	case unregRestored:
		// TS 23.380 §4.5.2 — "shall trigger matched originating services".
		if d, ok := s.fromASHeld(m, c); ok {
			return d
		}
		return proxy.Decision{Reject: 480, Why: "registration ended"}
	}
	id, svc := s.unregIdentity(u, c)
	switch {
	case id == nil:
		return proxy.Decision{Reject: 403, Why: "served user not in the profile from the HSS"}
	case id.Barred:
		return proxy.Decision{Reject: 403, Why: "served user is barred"} // step 1
	}
	s.fromASIOI(m)
	ch := s.newChain(cx.OriginatingUnregistered, id.Identity, u.private, svc, "")
	ch.unreg = u
	s.log.Info("request from an application server for an unregistered user", "served", id.Identity, "call_id", m.Get("Call-ID"))
	return s.filters(m, ch, s.routeOut(ch))
}

// fromASIOI is step 2: the received "orig-ioi" (type 3 from an AS) is not
// forwarded; nor is "transit-ioi" (step 5 e), step 7 a)).
func (s *SCSCF) fromASIOI(m *sip.Message) {
	m.Set("P-Charging-Vector", withoutParams(m.Get("P-Charging-Vector"), "orig-ioi", "transit-ioi"))
	if m.Get("P-Charging-Vector") == "" {
		m.Del("P-Charging-Vector")
	}
}
