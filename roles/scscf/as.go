package scscf

import (
	"strconv"
	"strings"

	"vectorcore-ims/internal/cx"
	"vectorcore-ims/internal/proxy"
	"vectorcore-ims/internal/sip"
	"vectorcore-ims/internal/transport"
)

// Requests sent to application servers: TS 24.229 §5.4.3.2 steps 3 to 5,
// §5.4.3.3 steps 1 to 4, §5.4.3.4, and what follows when an AS fails.
//
// Not yet:
//   - OPEN: §5.4.3.2 step 5 b) — regstate=unreg for ORIGINATING_UNREGISTERED
//     is not sent: requests from an AS on behalf of an unregistered user are
//     not served yet.
//   - OPEN: §5.4.3.2 steps 4B to 4D, §5.4.3.3 steps 3C, 3D — P-Asserted-Service
//     and the check of subscribed services.

// chain is the iFC sequence of one initial request, and what the S-CSCF
// needs when the request comes back from an AS.
type chain struct {
	// session is the session case (TS 29.228 Annex B): ORIGINATING_REGISTERED,
	// TERMINATING_REGISTERED, TERMINATING_UNREGISTERED or ORIGINATING_CDIV.
	session int
	served  string // the served user, as the HSS gave it
	private string
	svc     *service // its filters (compiled services do not change)
	ruri    string   // §5.4.3.3 step 1 — the saved Request-URI

	// Guarded by SCSCF.chainMu.
	next   int // index of the first unexecuted filter
	passes int // our Record-Route entries made for this chain

	unreg *unregistered // the kept profile, for TERMINATING_UNREGISTERED
}

// visit is one request sent to an AS. Its token is the original dialog
// identifier (§5.4.3.4): "an implementation specific token" that must let the
// S-CSCF "make the proper association"; each AS of a chain gets its own, so
// that a request back from one AS is not taken for one from another (the
// failure conditions of §5.4.3.2 and §5.4.3.3 speak of "the AS").
type visit struct {
	token    string
	ch       *chain
	returned bool // guarded by SCSCF.chainMu: a request came back with the token
}

// odiParam is the URI parameter of our Route entry that holds the token
// (§5.4.3.4: "a parameter in the S-CSCF URI").
const odiParam = "odi"

func (s *SCSCF) newChain(session int, served, private string, svc *service, ruri string) *chain {
	return &chain{session: session, served: served, private: private, svc: svc, ruri: ruri}
}

// newVisit records a request about to go to an AS; dropVisit forgets it
// when that request is over.
func (s *SCSCF) newVisit(ch *chain) *visit {
	v := &visit{token: sip.NewTag(), ch: ch}
	s.chainMu.Lock()
	s.visits[v.token] = v
	s.chainMu.Unlock()
	return v
}

func (s *SCSCF) dropVisit(v *visit) {
	s.chainMu.Lock()
	delete(s.visits, v.token)
	s.chainMu.Unlock()
}

// chainOf returns the chain whose token our Route entry carries, or nil:
// "an original dialog identifier that the S-CSCF previously placed in a Route
// header field" (§5.4.3.2 step 3, §5.4.3.3 step 1). It notes the return.
func (s *SCSCF) chainOf(own string) *chain {
	u, err := sip.ParseURI(own)
	if err != nil {
		return nil
	}
	token, ok := u.Params.Get(odiParam)
	if !ok || token == "" {
		return nil
	}
	s.chainMu.Lock()
	defer s.chainMu.Unlock()
	v := s.visits[token]
	if v == nil {
		return nil
	}
	v.returned = true
	return v.ch
}

// wasReturned reports that a request came back with the visit's token.
func (s *SCSCF) wasReturned(v *visit) bool {
	s.chainMu.Lock()
	defer s.chainMu.Unlock()
	return v.returned
}

// odiURI is our URI with the token (§5.4.3.2 step 5 a), §5.4.3.3 step 4 b)).
// For the originating case it keeps "orig", so that a request that comes back
// after the token is forgotten is still treated as originating (§5.4.3.1).
func (s *SCSCF) odiURI(v *visit) string {
	u, _ := sip.ParseURI(s.cfg().Name)
	u.Params = append(u.Params, sip.Param{Name: "lr"})
	if !terminatingCase(v.ch.session) {
		u.Params = append(u.Params, sip.Param{Name: "orig"})
	}
	u.Params = append(u.Params, sip.Param{Name: odiParam, Value: v.token, HasValue: true})
	return u.String()
}

// leg returns the Record-Route entry for the next pass of a chain. A request
// that comes back from an AS is record-routed again (step 13); the entries
// differ so that no phone can merge them (see recordRoute).
func (s *SCSCF) leg(ch *chain) string {
	s.chainMu.Lock()
	ch.passes++
	n := ch.passes
	s.chainMu.Unlock()
	name := "orig"
	switch {
	case terminatingCase(ch.session):
		name = "term"
	case ch.session == cx.OriginatingCDIV:
		// Its own name: the forwarded leg may pass us next to the caller's
		// originating leg of the same call (see recordRoute).
		name = "cdiv"
	}
	if n > 1 {
		name += strconv.Itoa(n)
	}
	return s.recordRoute(name)
}

// filters is §5.4.3.2 step 5 and §5.4.3.3 step 4: the request goes to the AS
// of the first unexecuted iFC that matches; with none it goes on with rest.
func (s *SCSCF) filters(m *sip.Message, ch *chain, rest func(*sip.Message) proxy.Decision) proxy.Decision {
	if ch.svc == nil {
		return rest(m)
	}
	t := trigger{m: m, session: ch.session}
	s.chainMu.Lock()
	var f *filter
	for i := ch.next; i < len(ch.svc.filters); i++ {
		if x := &ch.svc.filters[i]; x.part(ch.unreg != nil) && x.matches(t) {
			f, ch.next = x, i+1
			break
		}
	}
	if f == nil {
		ch.next = len(ch.svc.filters)
	}
	s.chainMu.Unlock()
	if f == nil {
		return rest(m)
	}
	return s.toAS(m, ch, f.Server, rest)
}

// cdivTriggers reports whether a filter of the served user would send the
// request to an AS for ORIGINATING_CDIV (§5.4.3.3 step 3, NOTE 4, NOTE 6).
func (s *SCSCF) cdivTriggers(m *sip.Message, ch *chain) bool {
	if ch.svc == nil {
		return false
	}
	t := trigger{m: m, session: cx.OriginatingCDIV}
	for i := range ch.svc.filters {
		if x := &ch.svc.filters[i]; x.part(ch.unreg != nil) && x.matches(t) {
			return true
		}
	}
	return false
}

// toAS forwards a request to an application server.
func (s *SCSCF) toAS(m *sip.Message, ch *chain, as cx.ApplicationServer, rest func(*sip.Message) proxy.Decision) proxy.Decision {
	// "execute the procedure from step 5" after a failure: on the request as
	// it was before it was readied for this AS.
	before := m.Clone()
	var hops []proxy.Hop
	var v *visit
	u, err := sip.ParseURI(as.Name)
	if err == nil && u.IsSIP() {
		// Step 5 b), step 4 c) — we support P-Served-User (RFC 5502).
		m.Set("P-Served-User", s.servedUser(ch))
		// Step 5 d), step 4 d) — a type 3 "orig-ioi" in place of any received.
		s.requestIOI(m, ioiType3)
		if !terminatingCase(ch.session) && !s.cfg().TrustAS {
			// Step 5 c) — an AS outside the trust domain.
			m.Set("P-Charging-Vector", withoutParams(m.Get("P-Charging-Vector"), "access-network-charging-info"))
			if m.Get("P-Charging-Vector") == "" {
				m.Del("P-Charging-Vector")
			}
		}
		if _, lr := u.Params.Get("lr"); !lr {
			u.Params = append(u.Params, sip.Param{Name: "lr"})
		}
		v = s.newVisit(ch)
		routes, _ := m.List("Route")
		route := append([]string{"<" + u.String() + ">", "<" + s.odiURI(v) + ">"}, routes...)
		for _, d := range s.asDests(ch, as.Name, u) {
			hops = append(hops, proxy.Hop{Dest: d, Timers: s.cfg().Timers, Route: route, Wait: s.cfg().ASWait,
				Waited: func() bool { return !s.wasReturned(v) }})
		}
	} else {
		s.log.Warn("filter names an unusable application server", "server", as.Name)
	}
	if len(hops) == 0 {
		if v != nil {
			s.dropVisit(v)
		}
		// Nowhere to send it: handled as an AS that does not answer.
		s.ASFailed.Add(1)
		if as.DefaultHandling == cx.SessionTerminated {
			return proxy.Decision{Reject: 500, Why: "application server " + as.Name + " not reachable; SESSION_TERMINATED"}
		}
		s.log.Warn("application server not reachable; session continued", "server", as.Name, "call_id", m.Get("Call-ID"))
		return s.filters(before, ch, rest)
	}
	s.ASForwarded.Add(1)
	s.log.Info("sent to application server", "method", m.Method, "server", as.Name, "served", ch.served,
		"case", caseName(ch.session), "call_id", m.Get("Call-ID"))
	rr := ""
	if dialogCreating(m.Method) && m.Method != "SUBSCRIBE" {
		// Step 13 b) (and §5.4.3.3 step 13) — to an AS in the trust domain,
		// "based on operator policy": isc.record_route (operator decision
		// 2026-12-05: on, so that requests in the dialog pass the S-CSCF).
		// OPEN: the spec lets the policy use anything an iFC can match;
		// one switch for all is built. An AS outside the trust domain and
		// SUBSCRIBE are not decided (SUBSCRIBE as in routing.go).
		if s.cfg().RecordRouteAS {
			rr = s.leg(ch)
		}
	}
	// The dialog through this pass is kept like any other (dialogs.go): an AS
	// acting as a B2BUA (§5.7.5) ends the dialog here and starts a new one,
	// so this pass may be the only one of the user's session.
	return proxy.Decision{Hops: hops, RecordRoute: rr, OnResponse: s.track(m, ch, rr), OnDone: func() { s.dropVisit(v) },
		Recover: func(last *sip.Message, heard bool) (*sip.Message, proxy.Decision, bool) {
			if !s.asFailed(v, last, heard) {
				return nil, proxy.Decision{}, false // "any final response": forwarded
			}
			s.ASFailed.Add(1)
			code := 0
			if last != nil {
				code = last.StatusCode
			}
			if as.DefaultHandling == cx.SessionTerminated {
				// The received response is forwarded; with none, the proxy
				// answers 408.
				s.log.Warn("application server failed; SESSION_TERMINATED", "server", as.Name, "code", code, "call_id", m.Get("Call-ID"))
				return nil, proxy.Decision{}, false
			}
			s.log.Warn("application server failed; session continued", "server", as.Name, "code", code, "call_id", m.Get("Call-ID"))
			again := before.Clone()
			d := s.filters(again, ch, rest)
			if d.Reject != 0 {
				s.Rejected.Add(1)
				s.log.Warn("request rejected", "code", d.Reject, "why", d.Why, "method", again.Method, "call_id", again.Get("Call-ID"))
			}
			then := d.OnDone
			d.OnDone = func() {
				s.dropVisit(v)
				if then != nil {
					then()
				}
			}
			return again, d, true
		}}
}

// asFailed is the condition of §5.4.3.2 and §5.4.3.3 for default handling:
// no response within the configured time (or none at all), or a 408 or 5xx
// "without previously receiving a 1xx response ... and without previously
// receiving a SIP request from the AS that contained the same original
// dialog identifier".
//
// OPEN: §5.4.3.2 a) "fails to receive a SIP response within a configurable
// time" has no exception for a request that came back from the AS; b) does.
// An AS acting as a proxy may send none (RFC 3261 §16.2: a 100 is a SHOULD,
// and none for a non-INVITE), and applying default handling then would route
// the request a second time. So the wait ends when the request comes back.
func (s *SCSCF) asFailed(v *visit, last *sip.Message, heard bool) bool {
	if last == nil {
		return true // a request that came back stops the wait (Hop.Waited)
	}
	if c := last.StatusCode; c != 408 && (c < 500 || c > 599) || heard {
		return false
	}
	return !s.wasReturned(v)
}

// asDests is where the request goes: §5.4.3.2 step 5 i), §5.4.3.3 step 4 h) —
// the address stored for the served user and the AS (§5.4.0, from the
// third-party REGISTER) if there is one, else what DNS says (RFC 3263).
func (s *SCSCF) asDests(ch *chain, name string, u sip.URI) []transport.Dest {
	// An unregistered user has no registration, so no stored address.
	if ch.private != "" && ch.svc != nil && ch.unreg == nil {
		sub := s.subscriber(ch.private)
		var dest transport.Dest
		found := false
		for _, r := range sub.regs {
			for i := range r.services {
				if &r.services[i] != ch.svc {
					continue
				}
				if link := r.as[name+"\x00"+toIdentity(r.services[i], r.public)]; link != nil && link.known {
					dest, found = link.dest, true
				}
			}
		}
		s.release(sub)
		if found {
			return []transport.Dest{dest}
		}
	}
	return s.resolve(u)
}

// servedUser is the P-Served-User value. With isc.served_user_params, the
// session case parameters of RFC 5502 §6 (TS 24.229 §5.4.3.2 step 5 b),
// §5.4.3.3 step 4 c)): only the registered cases are run, so regstate is
// always "reg".
func (s *SCSCF) servedUser(ch *chain) string {
	v := "<" + ch.served + ">"
	if !s.cfg().ServedUserParams {
		return v
	}
	switch ch.session {
	case cx.TerminatingRegistered:
		return v + ";sescase=term;regstate=reg"
	case cx.TerminatingUnregistered:
		// §5.4.3.3 step 4 c) second bullet.
		return v + ";sescase=term;regstate=unreg"
	case cx.OriginatingCDIV:
		// §5.4.3.2 step 5 b) third bullet: only "orig-cdiv" (RFC 8498 §6);
		// no regstate (operator decision 2026-12-11: as the spec says).
		return v + ";orig-cdiv"
	}
	return v + ";sescase=orig;regstate=reg"
}

func caseName(session int) string {
	switch session {
	case cx.TerminatingRegistered:
		return "terminating"
	case cx.TerminatingUnregistered:
		return "terminating unregistered"
	case cx.OriginatingCDIV:
		return "originating after diversion"
	}
	return "originating"
}

// terminatingCase reports a terminating session case; the others
// (ORIGINATING_REGISTERED, ORIGINATING_CDIV) follow §5.4.3.2.
func terminatingCase(session int) bool {
	return session == cx.TerminatingRegistered || session == cx.TerminatingUnregistered
}

// sameTarget is §5.4.3.3 step 3: the Request-URI of a request back from an
// AS matches the saved one when the canonical forms are equal (a) or one is
// an alias of the other (c). OPEN: b) — GRUUs are not supported.
func (ch *chain) sameTarget(ruri string) bool {
	now, saved := canonical(ruri), canonical(ch.ruri)
	if now == "" || saved == "" {
		return strings.EqualFold(ruri, ch.ruri)
	}
	if now == saved {
		return true
	}
	if ch.svc == nil {
		return false
	}
	for i := range ch.svc.ids {
		if canonical(ch.svc.ids[i].Identity) == saved {
			return ch.svc.alias(&ch.svc.ids[i], now)
		}
	}
	return false
}
