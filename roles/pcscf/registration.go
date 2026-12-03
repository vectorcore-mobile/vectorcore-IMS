package pcscf

import (
	"net/netip"
	"sync"
	"time"

	"vectorcore-ims/internal/sip"
	"vectorcore-ims/internal/transport"
)

// registration is one phone registered through this P-CSCF. Everything that
// belongs to it lives here and goes away with it.
type registration struct {
	token     string         // user part of our Path URI
	source    netip.AddrPort // where the phone's REGISTER came from
	sentBy    string
	privateID string
	contact   sip.URI
	network   string
	conn      *transport.Conn

	// Guarded by store.mu.
	serviceRoute []string // URIs, in order
	identities   []sip.NameAddr
	expiry       *time.Timer
	dialogs      map[string]*dialog
	removed      bool
	until        time.Time // end of the registration
	sub          *subscription
	signedOff    bool // deregistered; kept until the last transaction is over
}

// store holds all registrations and the calls that belong to them.
type store struct {
	mu       sync.Mutex
	byToken  map[string]*registration
	bySource map[netip.AddrPort]*registration
	dialogs  map[string]*dialog
	subs     map[string]*subscription
}

func newStore() *store {
	return &store{byToken: map[string]*registration{}, bySource: map[netip.AddrPort]*registration{}, dialogs: map[string]*dialog{}, subs: map[string]*subscription{}}
}

func (s *store) source(a netip.AddrPort) *registration {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.bySource[a]
}

func (s *store) token(t string) *registration {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r := s.byToken[t]; r != nil && !r.signedOff {
		return r
	}
	return nil
}

func (s *store) counts() (regs, dialogs int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.byToken), len(s.dialogs)
}

// save adds or refreshes a registration after a 200 to REGISTER. It returns a
// registration that is new, or nil.
func (s *store) save(r *registration, serviceRoute []string, ids []sip.NameAddr, life time.Duration) (added *registration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	old := s.bySource[r.source]
	if old != nil && old.token == r.token {
		old.sentBy, old.contact, old.network, old.conn = r.sentBy, r.contact, r.network, r.conn
		r = old
	} else {
		if old != nil {
			// TS 24.229 §5.2.2.3 — another user at the same address replaces it.
			s.remove(old)
		}
		r.dialogs = map[string]*dialog{}
		s.byToken[r.token], s.bySource[r.source] = r, r
		added = r
	}
	r.serviceRoute, r.identities, r.signedOff = serviceRoute, ids, false
	r.until = time.Now().Add(life)
	s.expire(r, life)
	return added
}

// expire ends r after life. Caller holds mu.
func (s *store) expire(r *registration, life time.Duration) {
	if r.expiry != nil {
		r.expiry.Stop()
	}
	var t *time.Timer
	t = time.AfterFunc(life, func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if r.expiry == t { // not refreshed in the meantime
			s.remove(r)
		}
	})
	r.expiry = t
}

// signOff removes the binding at once and the rest after wait.
// TS 24.229 §5.2.5.1 — associations go when the server transaction ends.
func (s *store) signOff(r *registration, wait time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !r.removed {
		r.signedOff = true
		s.expire(r, wait)
	}
}

// end removes a registration.
func (s *store) end(r *registration) {
	s.mu.Lock()
	s.remove(r)
	s.mu.Unlock()
}

// remove is the only way a registration ends. Caller holds mu.
//
// OPEN: TS 24.229 §5.2.8.1.4 — the P-CSCF must also send BYE for calls still
// up. That comes with call release (Milestone 3).
func (s *store) remove(r *registration) {
	if r.removed {
		return
	}
	r.removed = true
	if r.expiry != nil {
		r.expiry.Stop()
	}
	if r.sub != nil {
		s.removeSub(r.sub)
	}
	for _, d := range r.dialogs {
		s.removeDialog(d)
	}
	if s.byToken[r.token] == r {
		delete(s.byToken, r.token)
	}
	if s.bySource[r.source] == r {
		delete(s.bySource, r.source)
	}
}

// removeSub is the only way a subscription of ours ends. Caller holds mu.
func (s *store) removeSub(x *subscription) {
	x.removed = true
	if x.timer != nil {
		x.timer.Stop()
	}
	delete(s.subs, x.token)
	if x.reg.sub == x {
		x.reg.sub = nil
	}
}

// dialog is one call or subscription of one phone.
type dialog struct {
	token      string // user part of our Record-Route URI
	reg        *registration
	callID     string
	localTag   string // the phone's tag
	originated bool   // the phone started it
	icid       string

	// Guarded by store.mu.
	legs    map[string]*leg // by the far side's tag; several after forking
	answers bool            // a 2xx was seen
	removed bool
	expiry  *time.Timer // subscriptions only
}

type leg struct {
	routes    []string // Route URIs the phone must use, without ours
	confirmed bool
}

// addDialog reports false if the registration has ended.
func (s *store) addDialog(d *dialog) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if d.reg.removed {
		return false
	}
	s.dialogs[d.token], d.reg.dialogs[d.token] = d, d
	return true
}

func (s *store) endDialog(d *dialog) {
	s.mu.Lock()
	s.removeDialog(d)
	s.mu.Unlock()
}

// removeDialog is the only way a dialog ends. Caller holds mu.
func (s *store) removeDialog(d *dialog) {
	if d.removed {
		return
	}
	d.removed = true
	if d.expiry != nil {
		d.expiry.Stop()
	}
	delete(s.dialogs, d.token)
	delete(d.reg.dialogs, d.token)
}

func (s *store) dialog(token string) *dialog {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.dialogs[token]
}

// expireDialog ends a subscription that is not refreshed within life.
func (s *store) expireDialog(d *dialog, life time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if d.removed {
		return
	}
	if d.expiry != nil {
		d.expiry.Stop()
	}
	var t *time.Timer
	t = time.AfterFunc(life, func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if d.expiry == t {
			s.removeDialog(d)
		}
	})
	d.expiry = t
}

// setLeg stores what a 1xx or 2xx tells about the far side.
func (s *store) setLeg(d *dialog, tag string, routes []string, confirmed bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	l := d.legs[tag]
	if l == nil {
		l = &leg{routes: routes}
		d.legs[tag] = l
	}
	// RFC 3261 §13.2.2.4 — the 2xx sets the final route set.
	if confirmed && !l.confirmed {
		l.routes, l.confirmed, d.answers = routes, true, true
	}
}

// routes returns the route set for the far side's tag.
func (s *store) routes(d *dialog, tag string) ([]string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	l := d.legs[tag]
	if l == nil {
		return nil, false
	}
	return l.routes, true
}

// endLeg ends one far side, and the dialog when no answered one is left.
func (s *store) endLeg(d *dialog, tag string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(d.legs, tag)
	for _, l := range d.legs {
		if l.confirmed || !d.answers {
			return
		}
	}
	s.removeDialog(d)
}
