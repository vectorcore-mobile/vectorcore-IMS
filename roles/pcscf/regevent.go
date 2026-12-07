package pcscf

import (
	"encoding/xml"
	"errors"
	"strconv"
	"strings"
	"time"

	"vectorcore-ims/internal/proxy"
	"vectorcore-ims/internal/sip"
	"vectorcore-ims/internal/transport"
	"vectorcore-ims/internal/txn"
)

// refreshBefore is TS 24.229 §5.2.3 — refresh 600 seconds before the end, or at
// half time when the subscription is for 1200 seconds or less.
const refreshBefore = 600 * time.Second

// subscription is our reg-event subscription for one registration.
type subscription struct {
	token, callID, localTag string
	icid                    string
	reg                     *registration
	uri                     string // the default identity

	// Guarded by store.mu.
	cseq      uint32
	remoteTag string
	target    string   // remote target
	routes    []string // route set
	remoteSeq uint32
	notified  bool
	version   uint64
	hasDoc    bool
	granted   time.Duration // Expires of the last 2xx
	expires   time.Time
	timer     *time.Timer
	removed   bool
}

// arm sets the only timer. Caller holds store.mu.
func (p *PCSCF) arm(s *subscription, d time.Duration, f func()) {
	if s.timer != nil {
		s.timer.Stop()
	}
	if s.removed {
		return
	}
	var t *time.Timer
	t = time.AfterFunc(d, func() {
		p.store.mu.Lock()
		current := s.timer == t && !s.removed
		p.store.mu.Unlock()
		if current {
			f()
		}
	})
	s.timer = t
}

// subscribe starts the subscription (TS 24.229 §5.2.3).
//
// OPEN: §5.2.3 does not say what to do when the first SUBSCRIBE is refused. We
// try again only when the phone registers anew.
func (p *PCSCF) subscribe(reg *registration) {
	p.store.mu.Lock()
	if reg.removed || reg.signedOff || reg.sub != nil || len(reg.identities) == 0 {
		p.store.mu.Unlock()
		return
	}
	s := &subscription{token: "s" + sip.NewTag(), callID: sip.NewTag() + "@" + p.cfg().Host, localTag: sip.NewTag(),
		icid: newICID(), reg: reg}
	// 1) a) — the default identity as a SIP URI.
	for _, id := range reg.identities {
		if u, err := sip.ParseURI(id.URI); err == nil && u.Scheme == "sip" {
			s.uri = id.URI
			break
		}
	}
	if s.uri == "" {
		p.store.mu.Unlock()
		return
	}
	s.target = s.uri
	reg.sub, p.store.subs[s.token] = s, s
	p.store.mu.Unlock()
	p.sendSubscribe(s)
}

// sendSubscribe sends the first SUBSCRIBE or a refresh.
func (p *PCSCF) sendSubscribe(s *subscription) {
	p.store.mu.Lock()
	if s.removed || s.reg.signedOff {
		// No longer wanted: it is left to run out (TS 24.229 §5.2.4).
		p.store.mu.Unlock()
		return
	}
	s.cseq++
	to := "<" + s.uri + ">"
	if s.remoteTag != "" {
		to += ";tag=" + s.remoteTag
	}
	self := "sip:" + p.cfg().Host + ":" + strconv.Itoa(int(p.cfg().Addr.Port()))
	// 1) e) — longer than the registration.
	life := time.Until(s.reg.until)
	if life < 0 {
		life = 0
	}
	m := &sip.Message{Method: "SUBSCRIBE", RequestURI: s.target}
	for _, h := range [][2]string{
		{"Max-Forwards", "70"}, // RFC 3261 §8.1.1.6
		{"From", "<" + self + ">;tag=" + s.localTag},
		{"To", to},
		{"Call-ID", s.callID},
		{"CSeq", strconv.FormatUint(uint64(s.cseq), 10) + " SUBSCRIBE"},
		{"Contact", "<sip:" + s.token + "@" + p.cfg().Addr.String() + ">"},
		{"Event", "reg"},
		{"Accept", "application/reginfo+xml"},
		{"Expires", strconv.Itoa(int((life + refreshBefore).Seconds()))},
		{"P-Asserted-Identity", "<sip:" + s.reg.token + "@" + p.cfg().Host + ":" + strconv.Itoa(int(p.cfg().Addr.Port())) + ">"},
		{"Content-Length", "0"},
	} {
		m.Add(h[0], h[1])
	}
	first := s.remoteTag == ""
	if len(s.routes) > 0 {
		m.SetList("Route", bracket(s.routes)) // loose routers only
	}
	next := s.target
	if len(s.routes) > 0 {
		next = s.routes[0]
	}
	// RFC 6665 §4.1.2.4 — timer N: a NOTIFY must follow.
	p.arm(s, 64*p.cfg().Timers.T1, func() { p.endSub(s) })
	p.store.mu.Unlock()
	p.charge(m, s.icid)

	var hops []proxy.Hop
	if first {
		hops = p.icscfHops() // 4)
	} else if u, err := sip.ParseURI(next); err == nil {
		hops = p.resolve(u)
	}
	p.try(m, hops, func(r *sip.Message) { p.subscribeAnswer(s, first, r) })
}

// try sends m to the first hop that answers with something other than 503
// (RFC 3263 §4.3). done gets nil when none does.
func (p *PCSCF) try(m *sip.Message, hops []proxy.Hop, done func(*sip.Message)) {
	if len(hops) == 0 {
		done(nil)
		return
	}
	next := func() { p.try(m, hops[1:], done) }
	out := m.Clone()
	via := p.layer.Via(hops[0].Dest, sip.NewBranch())
	out.Prepend("Via", via.String())
	_, err := p.layer.Send(out, hops[0].Dest, hops[0].Timers, txn.Callbacks{
		Response: func(r *sip.Message) {
			switch {
			case r.StatusCode == 503:
				next()
			case r.StatusCode >= 200:
				done(r)
			}
		},
		Failed: func(error) { next() },
	})
	if err != nil {
		next()
	}
}

func (p *PCSCF) subscribeAnswer(s *subscription, first bool, r *sip.Message) {
	if r != nil && r.StatusCode < 300 {
		list, _ := uris(r, "Record-Route")
		contact, _ := sip.ParseNameAddr(r.Get("Contact"))
		p.store.mu.Lock()
		defer p.store.mu.Unlock()
		p.log.Info("reg-event SUBSCRIBE accepted", "reg", short(s.reg.token), "expires", r.Get("Expires"))
		if secs, err := strconv.ParseUint(r.Get("Expires"), 10, 32); err == nil {
			s.granted = time.Duration(secs) * time.Second
		}
		if first && s.remoteTag == "" { // no NOTIFY came first
			s.remoteTag, s.routes = tagOf(r, "To"), p.reversed(list, s.token)
			if contact.URI != "" {
				s.target = contact.URI
			}
		}
		return
	}
	code := 0
	if r != nil {
		code = r.StatusCode
	}
	p.log.Warn("reg-event SUBSCRIBE failed", "reg", short(s.reg.token), "code", code, "first", first)
	if first {
		p.endSub(s)
		return
	}
	if code == 481 {
		// TS 24.229 §5.2.3 — the subscription is gone; start a new one.
		p.endSub(s)
		p.subscribe(s.reg)
		return
	}
	// The old one stays valid until it ends (§5.2.3).
	p.store.mu.Lock()
	p.arm(s, time.Until(s.expires), func() { p.endSub(s) })
	p.store.mu.Unlock()
}

func (p *PCSCF) endSub(s *subscription) {
	p.store.mu.Lock()
	p.store.removeSub(s)
	p.store.mu.Unlock()
}

// isOurNotify reports whether a request is for us and not for a phone.
func (p *PCSCF) isOurNotify(src transport.Source, m *sip.Message) bool {
	u, err := sip.ParseURI(m.RequestURI)
	return m.Method == "NOTIFY" && err == nil && u.IsSIP() && u.User != "" && p.fromCore(src) && p.Local(u)
}

// Request implements txn.Core.
func (p *PCSCF) Request(tx *txn.Server) {
	if p.isOurNotify(tx.Src, tx.Req) {
		p.notify(tx)
		return
	}
	p.proxy.Request(tx)
}

// ACK implements txn.Core.
func (p *PCSCF) ACK(src transport.Source, m *sip.Message) { p.proxy.ACK(src, m) }

// notify handles a NOTIFY on one of our subscriptions.
func (p *PCSCF) notify(tx *txn.Server) {
	m := tx.Req
	u, _ := sip.ParseURI(m.RequestURI)
	seq, method, err := m.CSeq()
	contact, cerr := sip.ParseNameAddr(m.Get("Contact"))
	if err != nil || method != m.Method || cerr != nil {
		tx.Reply(400)
		return
	}
	if !strings.EqualFold(strings.TrimSpace(strings.SplitN(m.Get("Event"), ";", 2)[0]), "reg") {
		tx.Reply(489) // RFC 6665 §4.1.3
		return
	}
	far := tagOf(m, "From")
	list, _ := uris(m, "Record-Route")
	state, params, _ := strings.Cut(m.Get("Subscription-State"), ";")
	param := func(name string) string {
		for _, v := range strings.Split(params, ";") {
			if n, val, _ := strings.Cut(strings.TrimSpace(v), "="); strings.EqualFold(n, name) {
				return strings.TrimSpace(val)
			}
		}
		return ""
	}
	terminated := strings.EqualFold(strings.TrimSpace(state), "terminated")

	p.store.mu.Lock()
	s := p.store.subs[u.User]
	code := 0
	switch {
	case s == nil || s.callID != m.Get("Call-ID") || s.localTag != tagOf(m, "To") || far == "" || s.remoteTag != "" && s.remoteTag != far:
		code = 481
	case s.notified && seq <= s.remoteSeq:
		code = 500 // RFC 3261 §12.2.2
	}
	if code != 0 {
		p.store.mu.Unlock()
		tx.Reply(code)
		return
	}
	icid := s.icid // §5.2.4: that of the first request in the dialog
	if v := chargingParam(m, "icid-value"); !s.notified && v != "" {
		icid = v // §5.2.3: as received
	}
	if s.remoteTag == "" {
		// RFC 6665 §4.4.1 — this NOTIFY makes the dialog. We are the called
		// side of it, so the order stays.
		s.remoteTag, s.routes = far, list
	}
	s.target, s.remoteSeq, s.notified = contact.URI, uint32(seq), true
	life := s.granted
	if secs, err := strconv.ParseUint(param("expires"), 10, 32); err == nil {
		life = time.Duration(secs) * time.Second
	}
	if !terminated && life > 0 {
		s.expires = time.Now().Add(life)
		wait := life / 2
		if life > 2*refreshBefore {
			wait = life - refreshBefore
		}
		p.arm(s, wait, func() { p.sendSubscribe(s) })
	}
	reg, refresh := s.reg, false
	doc, err := parseReginfo(m)
	switch {
	case err != nil:
		p.log.Warn("reg-event document not read", "err", err)
	case doc != nil:
		refresh = p.apply(s, doc)
	}
	p.store.mu.Unlock()

	p.log.Info("reg-event NOTIFY", "reg", short(reg.token), "state", strings.TrimSpace(state), "reason", param("reason"), "document", doc != nil)
	r := sip.NewResponse(m, 200, tx.Tag)
	p.chargeResponse(r, icid, chargingParam(m, "orig-ioi"))
	tx.Respond(r)
	switch {
	case terminated:
		p.endSub(s)
		// RFC 6665 §4.1.3 — for these reasons a new one may follow at once.
		if reason := strings.ToLower(param("reason")); reason == "deactivated" || reason == "timeout" {
			go p.subscribe(reg)
		}
	case refresh:
		go p.sendSubscribe(s)
	}
}

// reginfo is the document of RFC 3680 §5.
type reginfo struct {
	XMLName       xml.Name `xml:"reginfo"`
	Version       string   `xml:"version,attr"`
	State         string   `xml:"state,attr"`
	Registrations []struct {
		AOR      string `xml:"aor,attr"`
		State    string `xml:"state,attr"`
		Wildcard string `xml:"wildcardedIdentity"`
		Contacts []struct {
			State string `xml:"state,attr"`
			Event string `xml:"event,attr"`
			URI   string `xml:"uri"`
			Name  string `xml:"display-name"`
		} `xml:"contact"`
	} `xml:"registration"`

	version uint64
}

func parseReginfo(m *sip.Message) (*reginfo, error) {
	if len(m.Body) == 0 {
		return nil, nil
	}
	ct, _, _ := strings.Cut(m.Get("Content-Type"), ";")
	if !strings.EqualFold(strings.TrimSpace(ct), "application/reginfo+xml") {
		return nil, errors.New("wrong content type")
	}
	return readReginfo(m.Body)
}

func readReginfo(b []byte) (*reginfo, error) {
	var d reginfo
	if err := xml.Unmarshal(b, &d); err != nil {
		return nil, err
	}
	var err error
	d.version, err = strconv.ParseUint(d.Version, 10, 64)
	return &d, err
}

// apply is TS 24.229 §5.2.4 and §5.2.5.2. It reports whether a refresh is
// needed because a document was missed. Caller holds store.mu.
func (p *PCSCF) apply(s *subscription, d *reginfo) (refresh bool) {
	// RFC 3680 §5 — versions.
	if s.hasDoc && d.version < s.version {
		return false
	}
	refresh = s.hasDoc && d.version > s.version && d.version-s.version > 1
	s.version, s.hasDoc = d.version, true

	reg, ended := s.reg, false
	for _, r := range d.Registrations {
		id := strings.TrimSpace(r.AOR)
		if w := strings.TrimSpace(r.Wildcard); w != "" {
			id = w
		}
		for _, c := range r.Contacts {
			if !sip.EqualURIs(strings.TrimSpace(c.URI), reg.contact.String()) {
				continue // another phone or another way in
			}
			switch {
			case r.State == "active" && c.State == "active" && (c.Event == "registered" || c.Event == "created"):
				reg.add(id, strings.TrimSpace(c.Name))
			case c.State == "terminated" || r.State == "terminated":
				switch c.Event {
				case "deactivated", "expired", "probation", "unregistered", "rejected":
					ended = reg.drop(id) || ended
				}
			}
		}
		// §5.2.5.2 — the whole identity is gone, whatever its contacts say.
		if r.State == "terminated" && len(r.Contacts) == 0 {
			ended = reg.drop(id) || ended
		}
	}
	if ended && len(reg.identities) == 0 && !reg.removed {
		// §5.2.5.2 NOTE 2 — kept just long enough for the phone's own NOTIFY.
		reg.signedOff = true
		p.log.Info("S-CSCF reports the registration over", "reg", short(reg.token), "remote", reg.source)
		p.store.expire(reg, 64*p.cfg().Timers.T1)
	}
	return refresh
}

// add and drop replace the list: others may be reading the old one.
func (r *registration) add(uri, name string) {
	for _, id := range r.identities {
		if sip.EqualURIs(id.URI, uri) {
			return
		}
	}
	// Characters that would end the value early make the name unusable.
	if strings.ContainsAny(name, "\"\\\r\n") {
		name = ""
	}
	if n, err := sip.ParseNameAddr("<" + uri + ">"); err == nil && !strings.ContainsAny(uri, "<> \r\n") {
		if name != "" {
			n.Display = `"` + name + `"`
		}
		r.identities = append(append([]sip.NameAddr(nil), r.identities...), n)
	}
}

func (r *registration) drop(uri string) bool {
	var keep []sip.NameAddr
	for _, id := range r.identities {
		if !sip.EqualURIs(id.URI, uri) {
			keep = append(keep, id)
		}
	}
	gone := len(keep) != len(r.identities)
	r.identities = keep
	return gone
}
