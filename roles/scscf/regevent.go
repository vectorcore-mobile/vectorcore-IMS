package scscf

import (
	"encoding/xml"
	"fmt"
	"hash/fnv"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"vectorcore-ims/internal/sip"
	"vectorcore-ims/internal/transport"
	"vectorcore-ims/internal/txn"
)

// The reg event package: TS 24.229 §5.4.2.1; RFC 3680; RFC 6665 (the S-CSCF
// is the notifier).

// regEventDefault is the subscription duration when a SUBSCRIBE has no
// Expires (RFC 3680 §4.4).
const regEventDefault = 3761 * time.Second

// watch is one subscription to the registration state of a user.
type watch struct {
	sub       *subscriber
	token     string // user part of our Contact: finds requests in the dialog
	callID    string
	localTag  string
	remoteTag string
	fromURI   string   // the subscriber's URI (From of its SUBSCRIBE)
	toURI     string   // the URI subscribed to (To of its SUBSCRIBE)
	target    string   // remote target, from the subscriber's Contact
	routes    []string // route set: Record-Route as received (RFC 3261 §12.1.1)
	remoteSeq uint32
	localSeq  uint32
	version   uint32 // RFC 3680 §5.1 — of the next document
	event     string // the Event header field, id parameter included (RFC 6665 §8.2.1)
	icid      string // §5.4.2.1.1 1B), 2)
	origIOI   string
	// fromAS: the subscriber is an AS of the user's filters, not the user or
	// a P-CSCF on its Path (§5.4.2.1.1, §5.4.2.1.2: type 3 IOIs, not type 1).
	fromAS bool
	// pcscf: the subscriber is a P-CSCF on the user's Path, not the user.
	pcscf   bool
	termIOI string // §5.4.2.1.2 — stored from responses to our NOTIFYs
	expires time.Time
	timer   *time.Timer
	done    bool
	// sent is closed when the last NOTIFY made has been sent (sendNotify).
	sent chan struct{}
}

// change is what an event did to one registration, for the next NOTIFY:
// the bindings it removed and the event of their <contact> elements.
type change struct {
	reg   *registration
	gone  []*binding
	event string // RFC 3680 §4.7.1: unregistered, expired, ...
	// foreign are the bindings of other users sharing a public identity
	// (Cx form) that ended; their event is "unregistered" (the cause is
	// theirs, not known here).
	foreign map[string][]binding
}

// isRegEvent reports a SUBSCRIBE for the reg event package.
func isRegEvent(m *sip.Message) bool {
	pkg, _, _ := strings.Cut(m.Get("Event"), ";")
	return strings.EqualFold(strings.TrimSpace(pkg), "reg")
}

// subscribe answers a SUBSCRIBE for the reg event package.
func (s *SCSCF) subscribe(tx *txn.Server) {
	s.Subscribes.Add(1)
	m := tx.Req
	to, err1 := sip.ParseNameAddr(m.Get("To"))
	from, err2 := sip.ParseNameAddr(m.Get("From"))
	contact, err3 := sip.ParseNameAddr(m.Get("Contact"))
	seq, _, err4 := m.CSeq()
	life, err5 := subscriptionLife(m, s.cfg().RegEventMaxExpires)
	if err1 != nil || err2 != nil || err3 != nil || err4 != nil || err5 != nil || from.Tag() == "" || m.Get("Call-ID") == "" {
		s.refuse(tx, 400, "bad SUBSCRIBE")
		return
	}
	if to.Tag() != "" {
		s.refresh(tx, life, uint32(seq), contact.URI)
		return
	}
	// RFC 3680 §4.5 — an Accept header field must include reginfo.
	if m.Count("Accept") > 0 {
		list, _ := m.List("Accept")
		ok := false
		for _, a := range list {
			t, _, _ := strings.Cut(a, ";")
			ok = ok || strings.EqualFold(strings.TrimSpace(t), "application/reginfo+xml")
		}
		if !ok {
			s.refuse(tx, 406, "Accept without application/reginfo+xml") // RFC 3261 §21.4.7
			return
		}
	}
	u, err := sip.ParseURI(m.RequestURI)
	aor := publicIdentity(u)
	private := ""
	if err == nil && aor != "" {
		private = s.applicablePrivate(aor, m)
		if private == "" && s.restoreUser(aor) { // srestore.go
			private = s.applicablePrivate(aor, m)
		}
	}
	if private == "" {
		s.refuse(tx, 480, "no binding for the Request-URI") // §5.4.2.1.1 0)
		return
	}
	sub := s.subscriber(private)
	defer s.release(sub)
	if !sub.bound(aor) {
		s.refuse(tx, 480, "no binding for the Request-URI")
		return
	}
	ok, fromAS := s.authorized(sub, m)
	if !ok {
		s.refuse(tx, 403, "subscriber not authorized") // §5.4.2.1.1 1)
		return
	}
	w := &watch{sub: sub, token: strings.ToLower(sip.NewTag()), callID: m.Get("Call-ID"), localTag: tx.Tag,
		remoteTag: from.Tag(), fromURI: from.URI, toURI: to.URI, target: contact.URI, remoteSeq: uint32(seq), event: m.Get("Event"),
		icid: pcvParam(m.Get("P-Charging-Vector"), "icid-value"), origIOI: pcvParam(m.Get("P-Charging-Vector"), "orig-ioi"), fromAS: fromAS}
	w.routes, _ = m.List("Record-Route")
	w.pcscf = !fromAS && !sub.asserts(m)
	s.answerSubscribe(tx, w, life)
	if life == 0 {
		// RFC 6665 §4.2.1.4 — a fetch: one NOTIFY, terminated, with the state.
		go s.sendNotify(s.notifyFor(w, nil, "terminated;reason=timeout"))
		return
	}
	s.keep(w, life)
	s.log.Info("reg-event subscription", "aor", aor, "expires", secs(life))
	s.storeWatch(w)
	go s.sendNotify(s.notifyFor(w, nil, ""))
}

// applicablePrivate is §5.4.2.1.1 4): of the private identities registered
// with aor, the one whose Service-Route is the top Route of the SUBSCRIBE (a)),
// else the one with a Path URI in its P-Asserted-Identity (b)).
// OPEN: when neither determines it (an AS, or NOTE 4) the clause says
// nothing; the first registered with a binding for aor is taken, and the
// subscription is to that user's registration state (which lists the other
// users' contacts for the shared identities, §5.4.2.1.2 3)).
func (s *SCSCF) applicablePrivate(aor string, m *sip.Message) string {
	list := s.privatesOf(aor)
	if len(list) < 2 {
		return s.privateOf(aor)
	}
	route := ""
	if routes, _ := m.List("Route"); len(routes) > 0 {
		if n, err := sip.ParseNameAddr(routes[0]); err == nil {
			route = n.URI
		}
	}
	pais, _ := m.List("P-Asserted-Identity")
	byRoute, byPath, first := "", "", ""
	for _, p := range list {
		sub := s.subscriber(p)
		if sub.bound(aor) {
			if first == "" {
				first = p
			}
			for _, r := range sub.regs {
				if route != "" && byRoute == "" && sameRoute(r.route, route) {
					byRoute = p
				}
				for _, b := range r.bindings {
					for _, x := range b.path {
						pn, err := sip.ParseNameAddr(x)
						for _, v := range pais {
							if an, err2 := sip.ParseNameAddr(v); err == nil && err2 == nil && byPath == "" && sameEntity(pn.URI, an.URI) {
								byPath = p
							}
						}
					}
				}
			}
		}
		s.release(sub)
	}
	switch {
	case byRoute != "":
		return byRoute
	case byPath != "":
		return byPath
	}
	return first
}

// routeToken is the "orig" value of a Service-Route entry of ours.
func routeToken(uri string) string {
	u, _ := sip.ParseURI(uri)
	t, _ := u.Params.Get("orig")
	return t
}

// sameRoute compares our Service-Route entry with a Route URI: user, host,
// port and the "orig" token (registrar.go, serviceRoute).
func sameRoute(ours, got string) bool {
	a, err1 := sip.ParseURI(ours)
	b, err2 := sip.ParseURI(got)
	if err1 != nil || err2 != nil || !sameEntity(ours, got) {
		return false
	}
	x, _ := a.Params.Get("orig")
	y, ok := b.Params.Get("orig")
	return ok && x == y
}

// subscriptionLife is the duration asked for, shortened to max (RFC 6665
// §4.2.1.1: "MAY shorten ... MUST NOT lengthen"; TS 24.229 §5.4.2.1.1 3)).
func subscriptionLife(m *sip.Message, max time.Duration) (time.Duration, error) {
	if m.Count("Expires") == 0 {
		return min(regEventDefault, max), nil
	}
	n, err := strconv.ParseUint(strings.TrimSpace(m.Get("Expires")), 10, 32)
	if err != nil || m.Count("Expires") > 1 {
		return 0, fmt.Errorf("bad Expires")
	}
	return min(time.Duration(n)*time.Second, max), nil
}

// refresh is a SUBSCRIBE in an existing dialog (RFC 6665 §4.2.1.4).
func (s *SCSCF) refresh(tx *txn.Server, life time.Duration, seq uint32, target string) {
	m := tx.Req
	u, _ := sip.ParseURI(m.RequestURI)
	s.mu.Lock()
	w := s.watches[strings.ToLower(u.User)]
	s.mu.Unlock()
	from, _ := sip.ParseNameAddr(m.Get("From"))
	to, _ := sip.ParseNameAddr(m.Get("To"))
	if w == nil && s.cfg().SCSCFRestoration {
		// Our Contact from before a restart: the dialog's identifiers find a
		// restored subscription (srestore.go).
		aor := canonical(to.URI)
		w = s.watchOf(m.Get("Call-ID"), to.Tag(), from.Tag())
		if w == nil && s.privateOf(aor) == "" && s.restoreUser(aor) {
			w = s.watchOf(m.Get("Call-ID"), to.Tag(), from.Tag())
		}
	}
	if w == nil {
		s.refuse(tx, 481, "no such subscription")
		return
	}
	sub := w.sub
	sub.mu.Lock()
	defer s.release(sub)
	switch {
	case w.done || w.callID != m.Get("Call-ID") || w.remoteTag != from.Tag() || w.localTag != to.Tag():
		s.refuse(tx, 481, "no such subscription")
		return
	case seq <= w.remoteSeq:
		s.refuse(tx, 500, "CSeq not higher") // RFC 3261 §12.2.2
		return
	}
	moved := w.target != target
	w.remoteSeq, w.target = seq, target
	s.answerSubscribe(tx, w, life)
	if life == 0 {
		s.drop(w)
		go s.sendNotify(s.notifyFor(w, nil, "terminated;reason=timeout")) // RFC 6665 §4.2.1.4
		return
	}
	s.keep(w, life)
	if moved {
		s.storeWatch(w)
	}
	go s.sendNotify(s.notifyFor(w, nil, "")) // RFC 6665 §4.2.1.2
}

// watchOf finds a subscription by its dialog: the Call-ID, our tag and the
// subscriber's.
func (s *SCSCF) watchOf(callID, local, remote string) *watch {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, w := range s.watches {
		if w.callID == callID && w.localTag == local && w.remoteTag == remote {
			return w
		}
	}
	return nil
}

// answerSubscribe sends the 200 (§5.4.2.1.1 3)): a type 3 "term-ioi" to an
// AS, a type 1 to the user or its P-CSCF.
func (s *SCSCF) answerSubscribe(tx *txn.Server, w *watch, life time.Duration) {
	r := s.responseTo(tx, 200, s.ioi(w.ioiType()))
	// RFC 3261 §12.1.1 — the UAS copies the Record-Route header fields of a
	// dialog-creating request into the response, so the subscriber learns the
	// route set (lab 2026-12-05: without it the P-CSCF refused the phone's
	// in-dialog SUBSCRIBE with 403).
	for _, h := range tx.Req.Headers {
		if strings.EqualFold(h.Name, "Record-Route") {
			r.Add("Record-Route", h.Value)
		}
	}
	r.Set("Expires", secs(life))
	r.Set("Contact", "<"+s.contactURI(w)+">")
	tx.Respond(r)
}

// contactURI is our Contact for a subscription: it identifies the dialog
// (§5.4.2.1.1 3) "an identifier uniquely associated to the SUBSCRIBE request").
func (s *SCSCF) contactURI(w *watch) string {
	return "sip:" + w.token + "@" + s.host + ":" + strconv.Itoa(int(s.cfg().Addr.Port()))
}

// refuse answers a SUBSCRIBE with an error.
//
// OPEN: §5.4.2.1.1 gives the "term-ioi" of an error response by who sent the
// SUBSCRIBE (an AS: type 3; the user or its Path: type 1). These errors come
// before that is known (or for one that is neither), so none is added.
func (s *SCSCF) refuse(tx *txn.Server, code int, why string) {
	s.Rejected.Add(1)
	s.log.Warn("SUBSCRIBE rejected", "code", code, "why", why, "remote", tx.Src.Remote, "call_id", tx.Req.Get("Call-ID"))
	tx.Respond(s.responseTo(tx, code, ""))
}

// ioiType is the type of the IOIs towards the subscriber.
func (w *watch) ioiType() int {
	if w.fromAS {
		return ioiType3
	}
	return ioiType1
}

// keep (re)arms the expiry of a subscription and records it. Caller holds sub.mu.
func (s *SCSCF) keep(w *watch, life time.Duration) {
	w.expires = time.Now().Add(life)
	if w.timer != nil {
		w.timer.Stop()
	}
	w.timer = time.AfterFunc(life, func() { s.watchExpired(w) })
	if !w.done && !w.listed() {
		w.sub.watches = append(w.sub.watches, w)
		s.mu.Lock()
		s.watches[w.token] = w
		s.mu.Unlock()
	}
}

func (w *watch) listed() bool {
	for _, x := range w.sub.watches {
		if x == w {
			return true
		}
	}
	return false
}

// drop ends a subscription. Caller holds sub.mu.
func (s *SCSCF) drop(w *watch) {
	w.done = true
	if w.timer != nil {
		w.timer.Stop()
	}
	for i, x := range w.sub.watches {
		if x == w {
			w.sub.watches = append(w.sub.watches[:i:i], w.sub.watches[i+1:]...)
			break
		}
	}
	s.mu.Lock()
	if s.watches[w.token] == w {
		delete(s.watches, w.token)
	}
	s.mu.Unlock()
}

// watchExpired: no refresh came. RFC 6665 §4.2.1.4 — NOTIFY "terminated" with
// reason "timeout".
func (s *SCSCF) watchExpired(w *watch) {
	sub := w.sub
	sub.mu.Lock()
	defer s.release(sub)
	if w.done || time.Now().Before(w.expires) {
		return
	}
	s.drop(w)
	go s.sendNotify(s.notifyFor(w, nil, "terminated;reason=timeout"))
}

// notifyAll is §5.4.2.1.2: a NOTIFY on every subscription of the user after
// an event. When no registration is left the subscriptions end (§5.4.2.1.2,
// last paragraphs). Caller holds sub.mu.
//
// OPEN: TS 24.229 §5.4.2.1.2 names no reason for the final NOTIFY when every
// registration is gone; "noresource" (RFC 6665 §4.1.3: do not re-subscribe)
// is sent. Kamailio sends none.
//
// TS 24.229 §5.4.2.1.2 3) — the users sharing a public identity see each
// other's contacts, so a contact added or removed is notified to their
// subscriptions too, each user under its own lock in turn.
func (s *SCSCF) notifyAll(sub *subscriber, changes []change) {
	for p, gone := range s.publish(sub) {
		go s.notifyShared(p, gone)
	}
	s.notifyWatchers(sub, changes)
}

// notifyShared notifies the subscriptions of the user with the private
// identity given of a change by another user sharing a public identity.
func (s *SCSCF) notifyShared(private string, gone map[string][]binding) {
	sub := s.subscriber(private)
	defer s.release(sub)
	var changes []change
	if len(gone) > 0 {
		changes = []change{{foreign: gone, event: "unregistered"}}
	}
	if sub.active() {
		s.notifyWatchers(sub, changes)
	}
}

// notifyWatchers sends the next NOTIFY on every subscription to the user.
// Caller holds sub.mu.
func (s *SCSCF) notifyWatchers(sub *subscriber, changes []change) {
	if len(sub.watches) == 0 {
		return
	}
	state := ""
	if !sub.active() {
		state = "terminated;reason=noresource"
	}
	var out []*notifyReq
	for _, w := range append([]*watch(nil), sub.watches...) {
		if state != "" {
			s.drop(w)
		}
		out = append(out, s.notifyFor(w, changes, state))
	}
	go func() {
		for _, m := range out {
			s.sendNotify(m)
		}
	}()
}

// active reports a registration with a binding.
func (sub *subscriber) active() bool {
	for _, r := range sub.regs {
		if len(r.bindings) > 0 {
			return true
		}
	}
	return false
}

// notifyFor builds the next NOTIFY of a subscription (§5.4.2.1.2 1) to 5)).
// state is the Subscription-State; "" is active with the time left. Caller
// holds sub.mu and must pass the result to sendNotify: the next one waits for it.
func (s *SCSCF) notifyFor(w *watch, changes []change, state string) *notifyReq {
	w.localSeq++
	if state == "" {
		left := int64(time.Until(w.expires).Round(time.Second) / time.Second)
		state = "active;expires=" + strconv.FormatInt(max(left, 0), 10) // RFC 6665 §4.2.2
	}
	to := "<" + w.remoteURI() + ">;tag=" + w.remoteTag
	m := &sip.Message{Method: "NOTIFY", RequestURI: w.target} // 1)
	for _, h := range [][2]string{
		{"Max-Forwards", "70"},
		{"From", w.localFrom()},
		{"To", to},
		{"Call-ID", w.callID},
		{"CSeq", strconv.FormatUint(uint64(w.localSeq), 10) + " NOTIFY"},
		{"Contact", "<" + s.contactURI(w) + ">"},
		{"Event", w.event}, // 2)
		{"Subscription-State", state},
		{"Content-Type", "application/reginfo+xml"},
	} {
		m.Add(h[0], h[1])
	}
	if len(w.routes) > 0 {
		m.SetList("Route", w.routes) // 1)
	}
	if w.icid != "" {
		// 5) — a type 3 "orig-ioi" towards an AS, a type 1 towards the user
		// or its Path; no "term-ioi".
		v := "icid-value=" + w.icid
		if ours := s.ioi(w.ioiType()); ours != "" {
			v += ";orig-ioi=" + ours
		}
		m.Add("P-Charging-Vector", v)
	}
	m.Body = s.reginfo(w.sub, changes, w.version)
	w.version++
	m.Add("Content-Length", "0") // set from the body when sent
	q := &notifyReq{w: w, m: m, next: w.nextHop(), after: w.sent, sent: make(chan struct{})}
	w.sent = q.sent
	return q
}

// remoteURI is the subscriber's URI: the From of its SUBSCRIBE is the To of
// our requests in the dialog (RFC 3261 §12.1.1).
func (w *watch) remoteURI() string { return w.fromURI }

func (w *watch) localFrom() string { return "<" + w.toURI + ">;tag=" + w.localTag }

// nextHop is where a NOTIFY goes first: the first route, or the target.
func (w *watch) nextHop() string {
	if len(w.routes) > 0 {
		if n, err := sip.ParseNameAddr(w.routes[0]); err == nil {
			return n.URI
		}
	}
	return w.target
}

type notifyReq struct {
	w    *watch
	m    *sip.Message
	next string
	// after is closed when the NOTIFY before on this subscription has been
	// sent, nil for the first; sent when this one has.
	after, sent chan struct{}
}

// sendNotify sends a NOTIFY, after the one made before it on the same
// subscription: RFC 3261 §12.2.2 — one with a lower CSeq that comes later
// "MUST be rejected with a 500". It does not wait for the answer. It must run
// without the subscriber locked: a failure is handled at once, and that takes
// the lock.
func (s *SCSCF) sendNotify(q *notifyReq) {
	if q == nil {
		return
	}
	if q.after != nil {
		<-q.after
	}
	defer close(q.sent)
	s.Notifies.Add(1)
	u, err := sip.ParseURI(q.next)
	var dests []transport.Dest
	if err == nil {
		dests = s.resolve(u)
	}
	s.try(q.m, dests, func(r *sip.Message, _ transport.Dest) { s.notifyAnswer(q, r) })
}

// notifyAnswer handles the final response to a NOTIFY (RFC 6665 §4.2.2).
func (s *SCSCF) notifyAnswer(q *notifyReq, r *sip.Message) {
	sub := q.w.sub
	sub.mu.Lock()
	defer s.release(sub)
	code := 0
	if r != nil {
		code = r.StatusCode
		if ioi := pcvParam(r.Get("P-Charging-Vector"), "term-ioi"); ioi != "" {
			q.w.termIOI = ioi
		}
	}
	if code >= 200 && code < 300 {
		return
	}
	s.NotifyFailed.Add(1)
	s.log.Warn("reg-event NOTIFY failed", "code", code, "call_id", q.w.callID)
	// "If the NOTIFY request fails due to expiration of SIP Timer F ... the
	// notifier SHOULD remove the subscription"; these codes "MUST".
	switch {
	case code == 0, code == 404, code == 405, code == 410, code == 416, code >= 480 && code <= 485, code == 489, code == 501, code == 604:
		if !q.w.done {
			s.drop(q.w)
		}
	}
}

// The registration information document (RFC 3680 §5).
type xmlReginfo struct {
	XMLName       xml.Name          `xml:"urn:ietf:params:xml:ns:reginfo reginfo"`
	Version       uint32            `xml:"version,attr"`
	State         string            `xml:"state,attr"`
	Registrations []xmlRegistration `xml:"registration"`
}

type xmlRegistration struct {
	AOR      string       `xml:"aor,attr"`
	ID       string       `xml:"id,attr"`
	State    string       `xml:"state,attr"`
	Contacts []xmlContact `xml:"contact"`
}

type xmlContact struct {
	ID      string     `xml:"id,attr"`
	State   string     `xml:"state,attr"`
	Event   string     `xml:"event,attr"`
	Expires *int64     `xml:"expires,attr,omitempty"`
	CallID  string     `xml:"callid,attr,omitempty"`
	CSeq    uint32     `xml:"cseq,attr,omitempty"`
	URI     string     `xml:"uri"`
	Name    string     `xml:"display-name,omitempty"`
	Params  []xmlParam `xml:"unknown-param"`
}

type xmlParam struct {
	Name  string `xml:"name,attr"`
	Value string `xml:",chardata"`
}

// reginfo is the body of a NOTIFY: the full state (§5.4.2.1.2 — no partial
// documents), with the registrations an event ended. Caller holds sub.mu.
func (s *SCSCF) reginfo(sub *subscriber, changes []change, version uint32) []byte {
	doc := xmlReginfo{Version: version, State: "full"}
	// RFC 3680 §5.1 — one <registration> per address-of-record: a registration
	// replaced by one of the same identity (step 4A) is merged into it.
	byAOR := map[string]*xmlRegistration{}
	var order []string
	seen := map[*registration]bool{}
	now := time.Now()
	add := func(reg *registration, gone []*binding, event string) {
		seen[reg] = true
		live := sub.regs[reg.public] == reg && len(reg.bindings) > 0
		for _, sv := range reg.services {
			for _, id := range sv.ids {
				// §5.4.2.1.2 — only non-barred public user identities.
				// OPEN: wildcarded identities (d), <wildcardedIdentity>) are left out.
				if id.Barred || id.WildcardPSI != "" || id.WildcardIMPU != "" {
					continue
				}
				x := byAOR[id.Identity]
				if x == nil {
					x = &xmlRegistration{AOR: id.Identity, ID: "r" + hash(id.Identity), State: "terminated"}
					byAOR[id.Identity] = x
					order = append(order, id.Identity)
				}
				if live {
					x.State = "active"
					for _, b := range reg.bindings {
						ev := b.event
						if ev == "registered" && id.Identity != reg.public {
							ev = "created" // e) IV) — registered by the S-CSCF (implicitly)
						}
						left := max(int64(b.expires.Sub(now).Round(time.Second)/time.Second), 0)
						x.Contacts = append(x.Contacts, contactElement(b, "active", ev, &left))
					}
				}
				for _, b := range gone {
					x.Contacts = append(x.Contacts, contactElement(b, "terminated", event, nil))
				}
			}
		}
	}
	for _, c := range changes {
		if c.reg != nil {
			add(c.reg, c.gone, c.event)
		}
	}
	for _, reg := range sub.regs {
		if !seen[reg] {
			add(reg, nil, "")
		}
	}
	for _, aor := range order {
		x := byAOR[aor]
		// 3) — "include any contact addresses registered by other users of
		// the shared public user identity".
		c := canonical(aor)
		for _, b := range s.sharedWith(c, sub.private) {
			left := max(int64(b.expires.Sub(now).Round(time.Second)/time.Second), 0)
			x.Contacts = append(x.Contacts, contactElement(&b, "active", b.event, &left))
			x.State = "active"
		}
		for _, ch := range changes {
			for _, b := range ch.foreign[c] {
				x.Contacts = append(x.Contacts, contactElement(&b, "terminated", ch.event, nil))
			}
		}
		// A contact still bound is not also reported gone (RFC 3680 §5.1: one
		// id per contact).
		active := map[string]bool{}
		for _, c := range x.Contacts {
			active[c.ID] = active[c.ID] || c.State == "active"
		}
		var keep []xmlContact
		for _, c := range x.Contacts {
			if c.State == "active" || !active[c.ID] {
				keep = append(keep, c)
			}
		}
		x.Contacts = keep
		doc.Registrations = append(doc.Registrations, *x)
	}
	b, _ := xml.Marshal(doc)
	return append([]byte(xml.Header), b...)
}

// contactElement is one <contact> (RFC 3680 §5.1; TS 24.229 §5.4.2.1.2 4) b), c), e), f)).
func contactElement(b *binding, state, event string, expires *int64) xmlContact {
	c := xmlContact{ID: "c" + hash(b.contact.URI), State: state, Event: event, Expires: expires,
		CallID: b.callID, CSeq: b.cseq, URI: b.contact.URI, Name: strings.Trim(b.contact.Display, `"`)}
	for _, p := range b.contact.Params {
		// RFC 3680 §5.1 — parameters not specified in RFC 3261 (q and expires are).
		if strings.EqualFold(p.Name, "q") || strings.EqualFold(p.Name, "expires") {
			continue
		}
		c.Params = append(c.Params, xmlParam{Name: p.Name, Value: strings.Trim(p.Value, `"`)})
	}
	return c
}

// hash makes the id attributes: the same for the same identity or contact
// within a subscription (RFC 3680 §5.1).
func hash(s string) string {
	h := fnv.New64a()
	h.Write([]byte(s))
	return strconv.FormatUint(h.Sum64(), 36)
}

// bound reports whether an identity of the user's implicit sets has a binding
// (§5.4.2.1.1 0)). Caller holds sub.mu.
func (sub *subscriber) bound(aor string) bool {
	for _, r := range sub.regs {
		if len(r.bindings) == 0 {
			continue
		}
		for _, sv := range r.services {
			for _, id := range sv.ids {
				if canonical(id.Identity) == aor {
					return true
				}
			}
		}
	}
	return false
}

// authorized is §5.4.2.1.1 1): the subscriber, from P-Asserted-Identity (NOTE 1),
// is a non-barred identity of the user, an entity in a Path of its bindings
// (its P-CSCF), or, in our trust domain, an AS of its filters. Caller holds sub.mu.
//
// fromAS tells which: an AS of the filters, or the user or an entity on its
// Path (the two cases of §5.4.2.1.1 3) for the IOI type).
func (s *SCSCF) authorized(sub *subscriber, m *sip.Message) (ok, fromAS bool) {
	list, _ := m.List("P-Asserted-Identity")
	for _, v := range list {
		n, err := sip.ParseNameAddr(v)
		if err != nil {
			continue
		}
		pai := n.URI
		as := false
		for _, r := range sub.regs {
			for _, sv := range r.services {
				for _, id := range sv.ids {
					if !id.Barred && canonical(id.Identity) != "" && canonical(id.Identity) == canonical(pai) {
						return true, false
					}
				}
				for _, f := range sv.filters {
					as = as || s.cfg().TrustAS && sameEntity(f.Server.Name, pai)
				}
			}
			for _, b := range r.bindings {
				for _, p := range b.path {
					if pn, err := sip.ParseNameAddr(p); err == nil && sameEntity(pn.URI, pai) {
						return true, false
					}
				}
			}
		}
		if as {
			return true, true
		}
	}
	return false, false
}

// asserts reports a P-Asserted-Identity that is a non-barred identity of the
// user. Caller holds sub.mu.
func (sub *subscriber) asserts(m *sip.Message) bool {
	list, _ := m.List("P-Asserted-Identity")
	for _, v := range list {
		n, err := sip.ParseNameAddr(v)
		if err != nil {
			continue
		}
		if c := canonical(n.URI); c != "" {
			if id, _, _ := sub.identity(c); id != nil && !id.Barred {
				return true
			}
		}
	}
	return false
}

// sameEntity compares the user, host and port of two SIP URIs, the parameters
// left out: a P-CSCF asserts its Path URI without them.
func sameEntity(a, b string) bool {
	x, err1 := sip.ParseURI(a)
	y, err2 := sip.ParseURI(b)
	return err1 == nil && err2 == nil && x.IsSIP() && y.IsSIP() && x.User == y.User &&
		strings.EqualFold(x.Host, y.Host) && x.Port == y.Port
}

// canonical is the Cx form of an identity, or "".
func canonical(v string) string {
	u, err := sip.ParseURI(v)
	if err != nil {
		return ""
	}
	return publicIdentity(u)
}

// privateOf finds a private identity a public one is registered with: the
// first registered, when several share it.
func (s *SCSCF) privateOf(aor string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if l := s.public[aor]; len(l) > 0 {
		return l[0]
	}
	return ""
}

// privatesOf lists the private identities a public one is registered with,
// oldest first (TS 23.228 §5.2.1 items 10, 12).
func (s *SCSCF) privatesOf(aor string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.public[aor])
}

// reindex records the identities of the user's implicit sets, so a SUBSCRIBE
// for any of them finds the user. Caller holds sub.mu.
func (s *SCSCF) reindex(sub *subscriber) {
	ids := map[string]bool{}
	var routes []string
	for _, r := range sub.regs {
		routes = append(routes, routeToken(r.route))
		for _, sv := range r.services {
			for _, id := range sv.ids {
				if c := canonical(id.Identity); c != "" {
					ids[c] = true
				}
			}
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	maps.DeleteFunc(s.routes, func(_, p string) bool { return p == sub.private })
	for _, t := range routes {
		s.routes[t] = sub.private
	}
	for k, v := range s.public {
		if i := slices.Index(v, sub.private); i >= 0 && !ids[k] {
			v = slices.Delete(slices.Clone(v), i, i+1)
			if len(v) == 0 {
				delete(s.public, k)
			} else {
				s.public[k] = v
			}
		}
	}
	for k := range ids {
		if !slices.Contains(s.public[k], sub.private) {
			s.public[k] = append(slices.Clone(s.public[k]), sub.private)
		}
	}
}

// publish copies the user's live bindings into s.shared, by public identity,
// and returns the other users sharing an identity that changed, with the
// bindings of this user they no longer see. Caller holds sub.mu.
func (s *SCSCF) publish(sub *subscriber) map[string]map[string][]binding {
	now := map[string][]binding{}
	for _, r := range sub.regs {
		if len(r.bindings) == 0 {
			continue
		}
		for _, sv := range r.services {
			for _, id := range sv.ids {
				c := canonical(id.Identity)
				if c == "" || id.Barred {
					continue
				}
				for _, b := range r.bindings {
					x := *b
					x.timer = nil
					if !slices.ContainsFunc(now[c], func(y binding) bool { return sip.EqualURIs(y.contact.URI, x.contact.URI) }) {
						now[c] = append(now[c], x)
					}
				}
			}
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	others := map[string]map[string][]binding{} // private -> public -> gone
	touch := func(c string, gone []binding) {
		for p := range s.shared[c] {
			if p == sub.private {
				continue
			}
			if others[p] == nil {
				others[p] = map[string][]binding{}
			}
			others[p][c] = append(others[p][c], gone...)
		}
	}
	has := func(list []binding, b binding) bool {
		return slices.ContainsFunc(list, func(y binding) bool { return sip.EqualURIs(y.contact.URI, b.contact.URI) })
	}
	// Only a contact added or removed is news to the others: a refresh is not.
	for c, users := range s.shared {
		old, had := users[sub.private]
		if !had {
			continue
		}
		var gone []binding
		for _, b := range old {
			if !has(now[c], b) {
				gone = append(gone, b)
			}
		}
		if _, still := now[c]; !still {
			delete(users, sub.private)
			if len(users) == 0 {
				delete(s.shared, c)
			}
		}
		if len(gone) > 0 {
			touch(c, gone)
		}
	}
	for c, list := range now {
		if s.shared[c] == nil {
			s.shared[c] = map[string][]binding{}
		}
		old := s.shared[c][sub.private]
		s.shared[c][sub.private] = list
		if slices.ContainsFunc(list, func(b binding) bool { return !has(old, b) }) {
			touch(c, nil)
		}
	}
	return others
}

// ownerOf returns the user (private identity) with the contact registered
// for a public identity (Cx form), or "".
func (s *SCSCF) ownerOf(c, contact string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	for p, list := range s.shared[c] {
		for _, b := range list {
			if sip.EqualURIs(b.contact.URI, contact) || sameEntity(b.contact.URI, contact) {
				return p
			}
		}
	}
	return ""
}

// sharedWith returns the bindings other users have for a public identity
// (Cx form). Caller may hold a subscriber's mu.
func (s *SCSCF) sharedWith(c, private string) []binding {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []binding
	for _, p := range s.public[c] {
		if p != private {
			out = append(out, s.shared[c][p]...)
		}
	}
	return out
}
