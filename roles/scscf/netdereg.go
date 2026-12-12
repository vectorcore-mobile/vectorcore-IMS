package scscf

import (
	"errors"
	"slices"

	"vectorcore-ims/internal/cx"
	"vectorcore-ims/internal/diameter/codec"
)

// Network-initiated deregistration (TS 24.229 §5.4.1.5): by the HSS (RTR,
// TS 29.228 §6.1.3) or by the operator through the management API (an
// "internal event in the S-CSCF", NOTE 1). And the user profile update from
// the HSS (PPR, TS 29.228 §6.2.2).
//
// Not yet:
//   - OPEN: §5.4.1.5, §5.4.5.1.2 — the sessions of the removed contacts are
//     released (dialogs.go) in the background as the registration is
//     removed, not strictly before it.
//   - OPEN: TS 29.228 table 6.1.3.1 — Reason-Info is "intended to be
//     forwarded to the user"; the reg event document has no place for it, so
//     it is only logged (operator decision 2026-12-05).
//   - Emergency registrations are not served by this S-CSCF, so an RTA never
//     carries Identity-with-Emergency-Registration (TS 29.228 §6.1.3.1).

// ErrNotRegistered means the public identity has no registration here.
var ErrNotRegistered = errors.New("not registered")

// ErrNotAllowed means registration.admin_deregister is off.
var ErrNotAllowed = errors.New("deregistration through the API is turned off")

// Terminate is the S-CSCF side of an RTR.
func (s *SCSCF) Terminate(t cx.Termination) cx.TerminationAnswer {
	ok := cx.TerminationAnswer{Result: cx.Result{Code: codec.DiameterSuccess}}
	s.log.Info("deregistration by the HSS", "private", t.Private, "associated", t.Associated, "public", t.Public,
		"reason", t.Reason.String(), "info", t.Info)
	event, quiet := "", false
	switch t.Reason {
	case cx.PermanentTermination:
		// "no other S-CSCF can be assigned": the UE is not expected to
		// register again (§5.4.1.5 4) b) i): "rejected"). Operator decision
		// 2026-12-05.
		event = "rejected"
	case cx.ServerChange:
		// TS 29.228 §6.1.3.1 — "the user is asked to re-register to all
		// existing registrations": "deactivated" (§5.4.1.5 4) b) i)).
		event = "deactivated"
	case cx.NewServerAssigned:
		// TS 29.228 §6.1.3.1 — "remove all information for all of the Public
		// Identities indicated in the request".
		// OPEN: §5.4.1.5 asks for a NOTIFY on any network-initiated
		// deregistration, but the user is already registered at the new
		// S-CSCF; a NOTIFY "terminated" through the P-CSCF would end that
		// registration too. Removed without NOTIFY or third-party REGISTER
		// (operator decision 2026-12-05).
		quiet = true
	case cx.RemoveSCSCF:
		// TS 29.228 §6.1.3.1 — only for unregistered identities: their kept
		// profiles go (unregistered.go).
		// OPEN: a REMOVE_S-CSCF naming a registered identity is not covered;
		// it is left registered.
		for _, p := range append([]string{t.Private}, t.Associated...) {
			s.dropUnregistered(p, t.Public)
		}
		return ok
	default:
		// TS 29.229 §6.3.17 defines only these four values.
		s.log.Warn("RTR with an unknown reason code ignored", "reason", uint32(t.Reason))
		return cx.TerminationAnswer{Result: cx.Result{Code: codec.DiameterUnableToComply}}
	}
	privates := append([]string{t.Private}, t.Associated...)
	for _, p := range privates {
		// Kept profiles of unregistered identities go too (unregistered.go).
		s.dropUnregistered(p, t.Public)
		s.mu.Lock()
		sub := s.subs[p]
		s.mu.Unlock()
		if sub == nil {
			// OPEN: TS 29.228 §6.1.3 gives no result for a private identity the
			// S-CSCF does not know; success, as there is nothing left to
			// deregister (operator decision 2026-12-05).
			continue
		}
		sub.mu.Lock()
		if sub.gone {
			sub.mu.Unlock()
			continue
		}
		if n := s.netDeregister(sub, t.Public, event, quiet, false); n > 0 && p != t.Private {
			ok.Deregistered = append(ok.Deregistered, p)
		}
		s.release(sub)
	}
	return ok
}

// Deregister ends the registration of a public identity on the operator's
// request: §5.4.1.5 with the HSS told by SAR ADMINISTRATIVE_DEREGISTRATION
// (TS 29.228 table 6.1.2.1). reregister chooses the <contact> event:
// "deactivated" (the UE may register again) or "rejected".
func (s *SCSCF) Deregister(public string, reregister bool) error {
	if !s.cfg().AdminDeregister {
		return ErrNotAllowed
	}
	// Every user registered with the identity (TS 23.228 §5.2.1 items 10,
	// 12): the operator deregisters the identity, not one of its users.
	event := "rejected"
	if reregister {
		event = "deactivated"
	}
	n := 0
	for _, private := range s.privatesOf(canonical(public)) {
		s.mu.Lock()
		sub := s.subs[private]
		s.mu.Unlock()
		if sub == nil {
			continue
		}
		sub.mu.Lock()
		if !sub.gone {
			n += s.netDeregister(sub, []string{public}, event, false, true)
		}
		s.release(sub)
	}
	if n == 0 {
		return ErrNotRegistered
	}
	return nil
}

// netDeregister removes the registrations of the user that hold one of the
// public identities (none: every registration), and returns how many. Each
// registration goes with its implicit set (§5.4.1.5: "the public user
// identity and its associated set of implicitly registered public user
// identities"). Unless quiet, the subscribers get a NOTIFY (§5.4.1.5 1) to
// 4)) and the application servers a third-party REGISTER with expiration
// zero (§5.4.1.5, §5.4.1.7). sar tells the HSS (an internal event only: for
// an RTR the HSS has already changed the state). Caller holds sub.mu.
func (s *SCSCF) netDeregister(sub *subscriber, public []string, event string, quiet, sar bool) int {
	var regs []*registration
	for _, reg := range sub.regs {
		if len(public) == 0 || reg.holds(public) {
			regs = append(regs, reg)
		}
	}
	if sub.auth != nil && (len(public) == 0 || slices.ContainsFunc(public, func(p string) bool { return sameID(p, sub.auth.public) })) {
		s.stopAuth(sub) // TS 29.228 §6.1.3.1 — "remove all the information"
	}
	if len(regs) == 0 {
		return 0
	}
	var changes []change
	for _, reg := range regs {
		gone := append([]*binding(nil), reg.bindings...)
		reg.stop()
		delete(sub.regs, reg.public)
		changes = append(changes, change{reg: reg, gone: gone, event: event})
		// §5.4.1.5 — the sessions of the contact, for "rejected" and
		// "deactivated" alike (5.4.5.1.2).
		s.endSessions(sub, gone, "deregistered by the network")
		s.Counters.Deregistered.Add(1)
		s.log.Info("deregistered by the network", "public", reg.public, "contacts", len(gone), "event", event, "quiet", quiet)
		if sar {
			s.assign(sub, []string{reg.public}, cx.AdministrativeDereg)
		}
	}
	s.reindex(sub)
	if quiet {
		if !sub.active() {
			for _, w := range append([]*watch(nil), sub.watches...) {
				s.drop(w)
			}
		}
		return len(regs)
	}
	s.notifyAll(sub, changes)
	for _, reg := range regs {
		if reg.last != nil {
			go s.sendAS(s.notifyAS(sub, reg, reg.last, nil, cx.DeRegistrationType, 0, false))
		}
	}
	return len(regs)
}

// holds reports whether one of the identities is in the registration's
// implicit set.
func (r *registration) holds(ids []string) bool {
	for _, id := range ids {
		if sameID(id, r.public) {
			return true
		}
		for _, sv := range r.services {
			for _, x := range sv.ids {
				if sameID(id, x.Identity) {
					return true
				}
			}
		}
	}
	return false
}

// Push is the S-CSCF side of a PPR (TS 29.228 §6.2.2.1).
func (s *SCSCF) Push(p cx.Push) cx.Result {
	unknown := cx.Result{Code: cx.UserUnknown, Experimental: true}
	s.mu.Lock()
	sub := s.subs[p.Private]
	s.mu.Unlock()
	if sub == nil {
		// table 6.2.2.1.1 — "the Private Identity is not found", unless it is
		// the user of a kept unregistered profile.
		return s.pushUnreg(p, unknown)
	}
	sub.mu.Lock()
	defer s.release(sub)
	if sub.gone || len(sub.regs) == 0 {
		return s.pushUnreg(p, unknown)
	}
	s.log.Info("user profile update from the HSS", "private", p.Private, "user_data", p.UserData != nil,
		"charging", p.Charging, "auth_data", p.SIPAuth)
	// OPEN: Charging-Information is not kept (see routing.go,
	// P-Charging-Function-Addresses); SIP Digest is not supported, so a
	// SIP-Auth-Data-Item has no use. Both are accepted and ignored.
	if p.UserData == nil {
		return cx.Result{Code: codec.DiameterSuccess}
	}
	profile, err := cx.ParseProfile(p.UserData)
	if err != nil {
		// Table 6.2.2.1.1 — "not recognised or supported"; the data in use is
		// kept (§6.2.2.1: "shall not overwrite").
		s.log.Warn("user profile update refused", "private", p.Private, "error", err)
		return cx.Result{Code: cx.NotSupportedData, Experimental: true}
	}
	services, err := compile(profile)
	if err != nil {
		s.log.Warn("user profile update refused", "private", p.Private, "error", err)
		return cx.Result{Code: cx.NotSupportedData, Experimental: true}
	}
	var ids []string
	for _, sv := range profile.Services {
		for _, id := range sv.Identities {
			ids = append(ids, id.Identity)
		}
	}
	n := 0
	for _, reg := range sub.regs {
		// §6.2.2.1 — "for the Public Identities indicated in the User profile".
		if !reg.holds(ids) {
			continue
		}
		reg.profile, reg.associated, reg.services = profile, associated(profile), services
		n++
	}
	if n == 0 {
		// The profile names none of this user's registered identities.
		return unknown
	}
	s.Counters.ProfileUpdates.Add(1)
	// OPEN: TS 24.229 says nothing of a reg event NOTIFY or third-party
	// REGISTER after a profile update; none is sent. A change of the implicit
	// set or of barring shows in the next NOTIFY.
	s.reindex(sub)
	return cx.Result{Code: codec.DiameterSuccess}
}

// pushUnreg is a PPR for a private identity with no registration here: the
// profile kept for it while unregistered is replaced (§6.2.2.1).
func (s *SCSCF) pushUnreg(p cx.Push, unknown cx.Result) cx.Result {
	if p.UserData == nil {
		if s.pushUnregistered(p.Private, nil) {
			return cx.Result{Code: codec.DiameterSuccess}
		}
		return unknown
	}
	profile, err := cx.ParseProfile(p.UserData)
	if err != nil {
		return cx.Result{Code: cx.NotSupportedData, Experimental: true}
	}
	services, err := compile(profile)
	if err != nil {
		return cx.Result{Code: cx.NotSupportedData, Experimental: true}
	}
	if !s.pushUnregistered(p.Private, services) {
		return unknown
	}
	s.Counters.ProfileUpdates.Add(1)
	s.log.Info("unregistered user's profile updated by the HSS", "private", p.Private)
	return cx.Result{Code: codec.DiameterSuccess}
}

// sameID compares two public identities in their Cx form (sip: or tel:).
func sameID(a, b string) bool {
	x := canonical(a)
	return x != "" && x == canonical(b)
}

// asTerminated is TS 24.229 §5.4.1.7, last paragraph: a third-party REGISTER
// to an AS whose filter says SESSION_TERMINATED got no response, 408 or 5xx.
// The registered public identity and its implicit set are deregistered for
// "the contact(s) registered in the REGISTER request causing the third-party
// REGISTER request" (§5.4.1.5). The HSS gets ADMINISTRATIVE_DEREGISTRATION
// (TS 29.229 §6.3.15: "due to administrative reasons or network issues").
//
// OPEN: §5.4.1.7 does not say which <contact> event to send. "deactivated"
// (§5.4.1.5: the S-CSCF expects the UE to register again, e.g. once the AS
// is back); while the AS stays down, the phone registers, is deregistered
// after the AS's timeout, and registers again.
func (s *SCSCF) asTerminated(q asRequest) {
	sub := q.sub
	sub.mu.Lock()
	defer s.release(sub)
	reg := q.reg
	if sub.gone || sub.regs[reg.public] != reg {
		return // already ended or replaced
	}
	req, err := s.parseRegister(q.in)
	if err != nil {
		return
	}
	var gone []*binding
	for _, c := range req.contacts {
		if b := reg.lookup(c.addr.URI); b != nil && c.expires != 0 && !slices.Contains(gone, b) {
			gone = append(gone, b)
		}
	}
	if len(gone) == 0 {
		return
	}
	for _, b := range gone {
		reg.remove(b)
	}
	s.endSessions(sub, gone, "application server failed") // §5.4.1.5
	s.Counters.Deregistered.Add(1)
	s.log.Info("deregistered by the network: application server failed", "public", reg.public, "server", q.server.Name, "contacts", len(gone))
	if len(reg.bindings) == 0 {
		delete(sub.regs, reg.public)
		s.assign(sub, []string{reg.public}, cx.AdministrativeDereg)
	}
	s.reindex(sub)
	s.notifyAll(sub, []change{{reg: reg, gone: gone, event: "deactivated"}})
	go s.sendAS(s.notifyAS(sub, reg, q.in, nil, cx.DeRegistrationType, 0, false))
}
