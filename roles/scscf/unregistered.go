package scscf

import (
	"sync"
	"time"

	"vectorcore-ims/internal/cx"
	"vectorcore-ims/internal/proxy"
	"vectorcore-ims/internal/sip"
)

// Requests from an AS for an unregistered user use the same kept profile
// (fromas.go, ORIGINATING_UNREGISTERED).
//
// Requests to an unregistered served user: TS 24.229 §5.4.3.3, the part
// "destined for an unregistered served user": the S-CSCF gets the user's
// profile with Cx SAR UNREGISTERED_USER (NOTE 27; TS 29.228 §6.1.2.1), runs
// the TERMINATING_UNREGISTERED filters, and answers 480 when no application
// server takes the request (item 3). TS 23.228 §5.12.1: the profile may be
// kept ("can omit the Cx-Put/Cx-Pull request if it has the relevant
// information"), and the S-CSCF "may deregister the Public User Identity at
// any time ... clearing the S-CSCF name": after registration.unregistered_keep
// (operator decision 2026-12-11: 1 h in the lab), with SAR
// TIMEOUT_DEREGISTRATION (TS 29.228 §6.1.2.1: "Unregistered" becomes "Not
// Registered" and the name is cleared; operator decision 2026-12-11: as the
// specs say).
//
// Not yet:
//   - OPEN: §5.4.3.3 NOTE 27 — P-Profile-Key and wildcarded identities are
//     not supported (as for registered users).

// unregistered is the profile of an unregistered user, kept for its keep
// time and while calls through it are up (operator decision 2026-12-11).
type unregistered struct {
	load    sync.Mutex // held while the SAR is out
	loaded  bool       // guarded by load
	public  string     // the identity the SAR named (Cx form)
	private string     // from the SAA (TS 29.228 §6.1.2.1: the HSS picks one)
	hss     string
	// Guarded by SCSCF.mu.
	services []service
	ids      []string // canonical identities indexed in SCSCF.unreg
	gone     bool
	timer    *time.Timer
}

// unregFor returns the kept profile for a canonical identity, or a new
// empty one, indexed under it until loaded.
func (s *SCSCF) unregFor(c string) *unregistered {
	s.mu.Lock()
	defer s.mu.Unlock()
	if u := s.unreg[c]; u != nil && !u.gone {
		return u
	}
	u := &unregistered{ids: []string{c}}
	s.unreg[c] = u
	return u
}

// dropUnreg forgets a kept profile (no SAR). Caller holds s.mu.
func (s *SCSCF) dropUnregLocked(u *unregistered) {
	if u.gone {
		return
	}
	u.gone = true
	if u.timer != nil {
		u.timer.Stop()
	}
	for _, c := range u.ids {
		if s.unreg[c] == u {
			delete(s.unreg, c)
		}
	}
}

// dropUnregistered forgets the kept profiles holding any of the identities
// (Cx or SIP form) or the private identity, without telling the HSS: the
// user registered (the REGISTRATION SAR replaces the state in the HSS) or the
// HSS removed it (RTR).
func (s *SCSCF) dropUnregistered(private string, ids []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var gone []*unregistered
	for _, u := range s.unreg {
		if private != "" && u.private == private {
			gone = append(gone, u)
		}
	}
	for _, id := range ids {
		if u := s.unreg[canonical(id)]; u != nil {
			gone = append(gone, u)
		}
	}
	for _, u := range gone {
		if u.loaded {
			s.log.Info("unregistered user's profile dropped", "public", u.public)
		}
		s.dropUnregLocked(u)
	}
}

// terminatingUnregistered is §5.4.3.3 for a served user with no registration
// here; c is the canonical Request-URI.
func (s *SCSCF) terminatingUnregistered(m *sip.Message, c string) proxy.Decision {
	u := s.unregFor(c)
	d, got := s.loadUnreg(u, c)
	switch got {
	case unregRefused:
		return d
	case unregRestored:
		// TS 23.380 §4.3.2 — "shall trigger matched registered services".
		if private := s.liveOf(c); private != "" {
			return s.terminatingHeld(m, c, private)
		}
		return proxy.Decision{Reject: 480, Why: "registration ended"}
	}
	id, svc := s.unregIdentity(u, c)
	switch {
	case id == nil:
		return proxy.Decision{Reject: 480, Why: "user not registered; the profile from the HSS does not hold the identity"}
	case id.Barred:
		return proxy.Decision{Reject: 404, Why: "served user is barred"} // step 1
	}
	// Step 7 — as for a registered user.
	m.Set("P-Charging-Vector", withoutParams(m.Get("P-Charging-Vector"), "orig-ioi", "term-ioi", "transit-ioi"))
	if m.Get("P-Charging-Vector") == "" {
		m.Del("P-Charging-Vector")
	}
	ch := s.newChain(cx.TerminatingUnregistered, id.Identity, u.private, svc, m.RequestURI)
	ch.unreg = u
	s.log.Info("request to an unregistered user", "served", id.Identity, "call_id", m.Get("Call-ID"))
	return s.filters(m, ch, s.deliver(ch)) // step 2: steps 1 to 4
}

// unregIdentity finds identity c (canonical) in a loaded profile.
func (s *SCSCF) unregIdentity(u *unregistered, c string) (*cx.PublicIdentity, *service) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range u.services {
		for j := range u.services[i].ids {
			if canonical(u.services[i].ids[j].Identity) == c {
				return &u.services[i].ids[j], &u.services[i]
			}
		}
	}
	return nil, nil
}

// unregLoad is what loadUnreg found.
type unregLoad int

const (
	unregRefused  unregLoad = iota // answer the request with the decision
	unregLoaded                    // the profile is in u
	unregRestored                  // registered: restored from the HSS (srestore.go)
)

// loadUnreg makes sure u holds the profile: NOTE 27, SAR UNREGISTERED_USER.
// On failure it returns the answer and drops u. A user the HSS has as
// registered, with us, is restored instead (TS 23.380 §4.3.2, §4.5.2).
func (s *SCSCF) loadUnreg(u *unregistered, c string) (proxy.Decision, unregLoad) {
	u.load.Lock()
	defer u.load.Unlock()
	if u.loaded {
		return proxy.Decision{}, unregLoaded
	}
	drop := func() {
		s.mu.Lock()
		s.dropUnregLocked(u)
		s.mu.Unlock()
	}
	fail := func(code int, why string) (proxy.Decision, unregLoad) {
		drop()
		return proxy.Decision{Reject: code, Why: why}, unregRefused
	}
	q := cx.AssignRequest{Public: []string{c}, ServerName: s.cfg().Name, Type: cx.UnregisteredUser, IMSRestoration: s.cfg().SCSCFRestoration}
	if q.IMSRestoration && s.privateOf(c) != "" {
		drop()
		return proxy.Decision{}, unregRestored // by the request before this one
	}
	a, err := s.hss.ServerAssignment(q)
	if err == nil && a.Result.Experimental && a.Result.Code == cx.InAssignmentType {
		ok, expired := s.restoreFrom(a, c, "", nil)
		if ok {
			drop()
			return proxy.Decision{}, unregRestored
		}
		if expired {
			// The HSS was told that the registration ran out: asked again, the
			// user is unregistered.
			a, err = s.hss.ServerAssignment(q)
		}
	}
	switch {
	case err != nil:
		// OPEN: §5.4.3.3 names no response for an SAR that is not answered;
		// 480 as before profiles were fetched (operator decision 2026-12-11).
		return fail(480, "user not registered; HSS did not answer the SAR")
	case a.Result.Experimental && a.Result.Code == cx.IdentityAlreadyRegistered && a.ServerName != "":
		// §5.4.3.3 — "another S-CSCF assigned for the user": 305 with it.
		d, got := fail(305, "the HSS names another S-CSCF")
		contact := "<" + a.ServerName + ">"
		d.OnResponse = func(r *sip.Message, local bool) {
			if local && r.StatusCode == 305 {
				r.Set("Contact", contact)
			}
		}
		return d, got
	case a.Result.Experimental && a.Result.Code == cx.UserUnknown:
		return fail(404, "user unknown") // as §5.3.2.1 for the I-CSCF: "may be a 404"
	case !a.Result.Success():
		return fail(480, "user not registered; HSS refused the SAR: "+a.Result.String())
	}
	profile, err := cx.ParseProfile(a.UserData)
	if err != nil {
		return fail(480, "user not registered; the profile from the HSS is unusable")
	}
	services, err := compile(profile)
	if err != nil {
		return fail(480, "user not registered; the filters from the HSS are unusable: "+err.Error())
	}
	keep := s.cfg().UnregisteredKeep
	s.mu.Lock()
	defer s.mu.Unlock()
	if u.gone {
		// Dropped while the SAR was out (the user registered, or an RTR).
		return proxy.Decision{Reject: 480, Why: "user not registered"}, unregRefused
	}
	u.loaded, u.public, u.private, u.hss, u.services = true, c, a.Private, a.HSS, services
	s.indexUnregLocked(u)
	u.timer = time.AfterFunc(keep, func() { s.unregExpired(u) })
	s.Counters.UnregisteredProfiles.Add(1)
	s.log.Info("unregistered user's profile from the HSS", "public", c, "private", a.Private, "keep", keep)
	return proxy.Decision{}, unregLoaded
}

// indexUnregLocked indexes every identity of the profile. Caller holds s.mu.
func (s *SCSCF) indexUnregLocked(u *unregistered) {
	for _, sv := range u.services {
		for _, id := range sv.ids {
			if c := canonical(id.Identity); c != "" && s.unreg[c] != u {
				if old := s.unreg[c]; old != nil && old != u {
					s.dropUnregLocked(old)
				}
				s.unreg[c] = u
				u.ids = append(u.ids, c)
			}
		}
	}
}

// unregExpired ends a kept profile after its keep time, unless calls through
// it are still up (operator decision 2026-12-11: the calls stay; the profile
// is checked again a keep time later).
func (s *SCSCF) unregExpired(u *unregistered) {
	if s.unregInCall(u) {
		s.mu.Lock()
		if !u.gone {
			u.timer = time.AfterFunc(s.cfg().UnregisteredKeep, func() { s.unregExpired(u) })
		}
		s.mu.Unlock()
		return
	}
	s.mu.Lock()
	if u.gone {
		s.mu.Unlock()
		return
	}
	s.dropUnregLocked(u)
	s.mu.Unlock()
	a, err := s.hss.ServerAssignment(cx.AssignRequest{Public: []string{u.public}, Private: u.private,
		ServerName: s.cfg().Name, Type: cx.TimeoutDeregistration, HaveData: true, HSS: u.hss})
	switch {
	case err != nil:
		s.log.Warn("deregistration of an unregistered user not answered", "public", u.public, "error", err)
	case !a.Result.Success():
		s.log.Warn("deregistration of an unregistered user refused", "public", u.public, "result", a.Result.String())
	default:
		s.log.Info("unregistered user's profile ended", "public", u.public)
	}
}

// unregInCall reports a dialog through a chain of the profile.
func (s *SCSCF) unregInCall(u *unregistered) bool {
	s.dlgMu.Lock()
	defer s.dlgMu.Unlock()
	for _, d := range s.dialogs {
		if d.ch != nil && d.ch.unreg == u {
			return true
		}
	}
	return false
}

// pushUnregistered applies a profile update from the HSS (PPR) to kept
// profiles of the private identity (services nil: no new profile); it
// reports whether there was one.
func (s *SCSCF) pushUnregistered(private string, services []service) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	seen := map[*unregistered]bool{}
	for _, u := range s.unreg {
		if u.private == private && !seen[u] {
			seen[u] = true
			if services != nil { // nil: no User-Data, the profile stays
				u.services = services
				s.indexUnregLocked(u)
			}
			n++
		}
	}
	return n > 0
}

// UnregisteredUsers lists the identities whose profiles are kept, for the web UI.
func (s *SCSCF) UnregisteredUsers() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	seen := map[*unregistered]bool{}
	for _, u := range s.unreg {
		if u.loaded && !seen[u] {
			seen[u] = true
			out = append(out, u.public)
		}
	}
	return out
}
