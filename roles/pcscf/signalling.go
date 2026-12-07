package pcscf

import "vectorcore-ims/internal/rx"

// Rx for the signalling path of a registration: TS 29.214 §4.4.5, §4.4.6.3, A.4
// and TS 29.213 §B.1. All optional; rx.registration turns it on. For phones on
// N5 the same is done with TS 29.514 §4.2.2.16 (n5.go); n5.registration turns
// it on.

// watchSignalling asks the PCRF to tell us when the signalling bearer is lost.
// TS 29.213 §B.1 steps 1-5 — after the registration, which it cannot undo.
// addr is the address of a registration that was just saved.
//
// OPEN: TS 29.214 A.4 speaks of the initial REGISTER. After a failed request or
// a lost bearer we ask again at the next REGISTER; is that intended?
func (p *PCSCF) watchSignalling(reg *registration) {
	if (p.rx == nil || !p.cfg().RxRegistration) && (p.n5 == nil || !p.cfg().N5Registration) {
		return
	}
	p.store.mu.Lock()
	r := p.store.byAddr[reg.place]
	if r == nil || r.removed || r.signedOff || r.token != reg.token {
		p.store.mu.Unlock()
		return
	}
	// TS 24.229 §5.2.6.4.3 NOTE 1 — a new REGISTER shows that the bearer is back.
	r.lost = false
	if r.signal != nil {
		p.store.mu.Unlock()
		return
	}
	if p.n5 != nil && (p.rx == nil || r.nr) { // useN5, with mu held
		if !p.cfg().N5Registration {
			p.store.mu.Unlock()
			return
		}
		p.watchSignallingN5(r) // unlocks mu
		return
	}
	if p.rx == nil || !p.cfg().RxRegistration {
		p.store.mu.Unlock()
		return
	}
	var s *rx.Session
	var ps policySession
	s = p.rx.NewSession(func(cause uint32) { p.signallingAborted(r, ps, cause) })
	ps = rxSession{s}
	s.OnEvent(func(actions []uint32) {
		for _, a := range actions {
			if a == rx.LossOfBearer || a == rx.ReleaseOfBearer {
				p.signallingLost(r, ps, "reported by the PCRF")
				return
			}
		}
	})
	r.signal = ps
	q := rx.Request{UE: r.place.ueAddr(), Signalling: true}
	p.store.mu.Unlock()
	go func() {
		err := s.Authorize(q)
		if err == nil {
			p.log.Info("signalling path watched", "reg", short(r.token))
			return
		}
		// The registration goes on. The session is closed, so that the next
		// REGISTER asks with a new one.
		p.log.Warn("signalling path not watched", "reg", short(r.token), "err", err)
		p.endSignal(r, ps)
	}()
}

// endSignal closes s if it is still the one in use.
func (p *PCSCF) endSignal(r *registration, s policySession) (current bool) {
	p.store.mu.Lock()
	defer p.store.mu.Unlock()
	if r.signal == s {
		r.signal = nil
		current = true
	}
	s.End()
	return current
}

// signallingAborted handles an abort by the PCRF. TS 29.214 §4.4.6.1 — it comes
// when the IP-CAN session ends. §5.3.1 — with these causes a bearer is gone.
//
// OPEN: TS 29.214 §4.4.6.1 names no Abort-Cause. Must other causes, or none, count
// as a lost signalling bearer? They only end the session here; a missing cause
// reads as BEARER_RELEASED.
func (p *PCSCF) signallingAborted(r *registration, s policySession, cause uint32) {
	if cause == rx.BearerReleased || cause == rx.InsufficientBearerResources {
		p.signallingLost(r, s, "session aborted by the PCRF")
		return
	}
	p.endSignal(r, s)
}

// signallingLost ends the calls of the phone and refuses new ones until it
// registers again. TS 24.229 §5.2.6.4.3 1), §5.2.6.4.7 1), §5.2.8.1.1, §5.2.8.1.2.
// TS 29.214 §4.4.6.3 — we may end the session then.
func (p *PCSCF) signallingLost(r *registration, s policySession, why string) {
	p.store.mu.Lock()
	if r.removed || r.signal != s {
		p.store.mu.Unlock()
		s.End()
		return
	}
	r.signal, r.lost = nil, true
	var calls []*dialog
	for _, d := range r.dialogs {
		if d.media != nil { // INVITE
			calls = append(calls, d)
		}
	}
	p.store.mu.Unlock()
	s.End()
	p.log.Warn("signalling bearer lost", "reg", short(r.token), "why", why, "calls", len(calls))
	for _, d := range calls {
		p.release(d)
	}
}
