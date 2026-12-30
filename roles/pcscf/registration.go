package pcscf

import (
	"log/slog"
	"net/netip"
	"sync"
	"time"

	"vectorcore-ims/internal/sip"
	"vectorcore-ims/internal/transport"
)

// registration is one phone registered through this P-CSCF. Everything that
// belongs to it lives here and goes away with it.
type registration struct {
	token     string     // user part of our Path URI
	addr      netip.Addr // the source address: the phone's, or its NAT's; never changes
	place     place      // how requests from the phone are known; never changes
	privateID string

	// Guarded by store.mu.
	source       netip.AddrPort // where the last REGISTER came from
	sentBy       string
	agent        string // User-Agent, for display only
	contact      sip.URI
	network      string
	conn         *transport.Conn
	serviceRoute []string // URIs, in order
	identities   []sip.NameAddr
	expiry       *time.Timer
	dialogs      map[string]*dialog
	removed      bool
	until        time.Time // end of the registration
	sub          *subscription
	sets         []*saSet // IPsec; cur is used to send, next was not used yet
	cur, next    *saSet
	signal       policySession // signalling path, Rx or N5; nil when not watched
	lost         bool          // the signalling bearer is lost
	nr           bool          // the last REGISTER came over NR (onNR)
	signedOff    bool          // deregistered; kept until the last transaction is over
	// guest is a phone that is not registered and makes an emergency request
	// (TS 24.229 §5.2.10.2). It is not in byToken or byAddr; it holds its
	// dialogs and goes away with the last one.
	guest bool
}

// store holds all registrations and the calls that belong to them.
type store struct {
	mu      sync.Mutex
	byToken map[string]*registration
	// byAddr is the IP address check table (TS 33.203 §N.2.1.1). RFC 5626 is not
	// used here, so the port is not part of it: NOTE 5 says that a phone must
	// be able to open new connections. Behind a NAT the phone's own address is
	// part of it too (see place).
	byAddr  map[place]*registration
	guests  map[place]*registration
	dialogs map[string]*dialog
	subs    map[string]*subscription
	// dropSets ends the IPsec sets of a registration; nil without IPsec.
	dropSets func(*registration)
	log      *slog.Logger
}

func newStore(log *slog.Logger) *store {
	return &store{byToken: map[string]*registration{}, byAddr: map[place]*registration{}, guests: map[place]*registration{}, dialogs: map[string]*dialog{}, subs: map[string]*subscription{}, log: log}
}

// source is the registration of the phone a request came from.
func (s *store) source(w place) *registration {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.byAddr[w]
}

// anyAt reports whether some phone is registered at a source address. It is for
// responses, whose top Via is ours and so cannot tell phones behind a NAT apart.
func (s *store) anyAt(a netip.Addr) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for w := range s.byAddr {
		if w.addr == a.Unmap() {
			return true
		}
	}
	for w := range s.guests {
		if w.addr == a.Unmap() {
			return true
		}
	}
	return false
}

// guest returns the guest at a place, or nil.
func (s *store) guest(w place) *registration {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.guests[w]
}

// guestFor returns the guest at a place, made from the request if there is none.
func (s *store) guestFor(w place, src transport.Source, contact sip.URI) *registration {
	s.mu.Lock()
	defer s.mu.Unlock()
	if g := s.guests[w]; g != nil {
		return g
	}
	g := &registration{token: "g" + sip.NewTag(), addr: w.addr, place: w, guest: true, source: src.Remote,
		network: src.Network, conn: src.Conn, contact: contact, dialogs: map[string]*dialog{}}
	s.guests[w] = g
	s.log.Info("emergency guest", "reg", short(g.token), "remote", src.Remote)
	return g
}

// dropGuest removes a guest that has no dialog left. Caller holds mu.
func (s *store) dropGuest(g *registration) {
	if g.guest && len(g.dialogs) == 0 && s.guests[g.place] == g {
		delete(s.guests, g.place)
		s.log.Info("emergency guest gone", "reg", short(g.token))
	}
}

// endGuest is dropGuest for callers without mu.
func (s *store) endGuest(g *registration) {
	s.mu.Lock()
	s.dropGuest(g)
	s.mu.Unlock()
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
	old := s.byAddr[r.place]
	if old != nil && old.token == r.token {
		old.source, old.sentBy, old.contact, old.network, old.conn, old.agent, old.nr = r.source, r.sentBy, r.contact, r.network, r.conn, r.agent, r.nr
		r = old
	} else {
		if old != nil {
			// TS 33.203 §N.2.1.1 — another user at the same address replaces it.
			s.remove(old, "replaced by another user")
		}
		r.dialogs = map[string]*dialog{}
		s.byToken[r.token], s.byAddr[r.place] = r, r
		added = r
	}
	r.serviceRoute, r.identities, r.signedOff = serviceRoute, ids, false
	r.until = time.Now().Add(life)
	s.log.Info("registered", "new", added != nil, "reg", short(r.token), "remote", r.source, "network", r.network, "seconds", int(life.Seconds()), "identities", len(ids))
	s.expire(r, life)
	return added
}

// expire ends r after life. Caller holds mu.
func (s *store) expire(r *registration, life time.Duration) {
	if r.expiry != nil {
		r.expiry.Stop()
	}
	why := "expired"
	if r.signedOff {
		why = "signed off"
	}
	var t *time.Timer
	t = time.AfterFunc(life, func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if r.expiry == t { // not refreshed in the meantime
			s.remove(r, why)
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
		r.endSignal() // TS 29.214 A.4
		s.log.Info("phone signed off", "reg", short(r.token), "remote", r.source)
		s.expire(r, wait)
	}
}

// end removes a registration.
func (s *store) end(r *registration, why string) {
	s.mu.Lock()
	s.remove(r, why)
	s.mu.Unlock()
}

// remove is the only way a registration ends. Caller holds mu.
//
// TS 24.229 §5.2.8.1.4 — calls still up are dropped "without performing any
// further SIP transactions": no BYE. Ending their media tells the PCRF (NOTE).
func (s *store) remove(r *registration, why string) {
	if r.removed {
		return
	}
	r.removed = true
	r.endSignal()
	s.log.Info("registration ended", "reg", short(r.token), "remote", r.source, "why", why)
	if r.expiry != nil {
		r.expiry.Stop()
	}
	if r.sub != nil {
		s.removeSub(r.sub)
	}
	for _, d := range r.dialogs {
		s.removeDialog(d, "registration ended")
	}
	if s.dropSets != nil {
		s.dropSets(r)
	}
	if s.byToken[r.token] == r {
		delete(s.byToken, r.token)
	}
	if s.byAddr[r.place] == r {
		delete(s.byAddr, r.place)
	}
}

// endSignal closes the signalling path session. Caller holds store.mu.
func (r *registration) endSignal() {
	if r.signal != nil {
		r.signal.End() // does not block
		r.signal = nil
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
	emergency  string // the service URN of an emergency request, or ""

	// Guarded by store.mu.
	legs    map[string]*leg // by the far side's tag; several after forking
	answers bool            // a 2xx was seen
	removed bool
	expiry  *time.Timer // subscriptions only
	// Calls only.
	call      *callInfo  // set before the dialog is added
	media     *callMedia // set before the dialog is added; nil without Rx and rtpengine
	cseq      uint32     // last CSeq sent by the phone
	abort     func(code int, reason string)
	lost      *time.Timer            // the PCRF aborted the session
	lostMedia map[uint32]*time.Timer // media without a bearer, by component number
	limit     *time.Timer            // the longest call of a guest (Emergency.GuestLimit)
	releasing bool                   // we are ending the call
}

type leg struct {
	routes []string // Route URIs the phone must use, without ours
	// For a BYE from here: both sides as name-addr with tag, and the target.
	local, remote, contact string
	confirmed              bool
	session                *time.Timer // RFC 4028 session expiration; nil when none
}

// addDialog reports false if the registration has ended.
func (s *store) addDialog(d *dialog) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if d.reg.removed {
		return false
	}
	s.log.Info("dialog started", "dialog", short(d.token), "kind", kind(d), "reg", short(d.reg.token), "call_id", d.callID)
	s.dialogs[d.token], d.reg.dialogs[d.token] = d, d
	return true
}

func (s *store) endDialog(d *dialog, why string) {
	s.mu.Lock()
	s.removeDialog(d, why)
	s.mu.Unlock()
}

// removeDialog is the only way a dialog ends. Caller holds mu.
func (s *store) removeDialog(d *dialog, why string) {
	if d.removed {
		return
	}
	d.removed = true
	s.log.Info("dialog ended", "dialog", short(d.token), "kind", kind(d), "call_id", d.callID, "why", why)
	if d.expiry != nil {
		d.expiry.Stop()
	}
	if d.lost != nil {
		d.lost.Stop()
	}
	for _, t := range d.lostMedia {
		t.Stop()
	}
	if d.limit != nil {
		d.limit.Stop()
	}
	for _, l := range d.legs {
		if l.session != nil {
			l.session.Stop()
		}
	}
	if d.media != nil {
		d.media.end()
	}
	delete(s.dialogs, d.token)
	delete(d.reg.dialogs, d.token)
	s.dropGuest(d.reg)
}

func (s *store) isAnswered(d *dialog) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return d.answers
}

func (s *store) isReleasing(d *dialog) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return d.releasing
}

// sentCSeq notes the phone's CSeq.
func (s *store) sentCSeq(d *dialog, m *sip.Message) {
	if n, _, err := m.CSeq(); err == nil {
		s.mu.Lock()
		d.cseq = max(d.cseq, n)
		s.mu.Unlock()
	}
}

// names notes both sides of a confirmed leg. Empty values change nothing.
func (s *store) names(d *dialog, tag, local, remote, contact string) {
	n, err := sip.ParseNameAddr(contact)
	s.mu.Lock()
	defer s.mu.Unlock()
	l := d.legs[tag]
	if l == nil {
		return
	}
	if local != "" {
		l.local, l.remote = local, remote
	}
	if err == nil {
		l.contact = n.URI
	}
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
			s.removeDialog(d, "subscription expired")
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
		if d.call != nil && d.call.answered.IsZero() {
			d.call.answered = time.Now()
		}
		s.log.Info("dialog answered", "dialog", short(d.token), "call_id", d.callID)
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
	s.dropLeg(d, tag, "finished")
}

// dropLeg is endLeg with the reason the dialog ends. Caller holds mu.
func (s *store) dropLeg(d *dialog, tag, why string) {
	if l := d.legs[tag]; l != nil && l.session != nil {
		l.session.Stop()
	}
	delete(d.legs, tag)
	for _, l := range d.legs {
		if l.confirmed || !d.answers {
			return
		}
	}
	s.removeDialog(d, why)
}
