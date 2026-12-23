package scscf

import (
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"time"

	"vectorcore-ims/internal/sip"
	"vectorcore-ims/internal/transport"
)

// Session state and release: TS 24.229 §5.4.5. The S-CSCF keeps the
// INVITE dialogs it record-routes (one per Record-Route entry, "leg", that it
// added), so that it can release them (§5.4.5.1.2): when a registration ends
// by the network (§5.4.1.5), by the user (§5.4.1.4.1), by expiry
// (§5.4.5.1.2A) or is replaced from a new contact (§5.4.1.2.2 step 4A a)).
//
// Not yet:
//   - OPEN: §5.4.5.1.2 1), 4) — the BYE towards the far end is to pass "the
//     internal service control" (the iFCs); it follows the dialog's route
//     set, which holds any AS that record-routed.
//   - OPEN: §5.4.5.1.2 — "a Reason header field that contains proper SIP
//     response code": the clause names none; 480 is used.
//   - OPEN: a dialog whose BYE does not pass the S-CSCF stays until its
//     session timer runs out (RFC 4028 §8, when one was agreed) or the
//     served contact is released; nothing else removes it.
//   - OPEN: §5.4.5.1.1 — sessions being set up are not cancelled.
//   - OPEN: GRUU contacts (§5.4.5.1.2 2) a), b)) are not supported.

// dialog is one INVITE dialog through one of our Record-Route entries.
type dialog struct {
	key     string
	session int    // the chain's session case (see chain)
	private string // the served user
	served  string // the served user's contact: the caller's or the callee's
	callID  string
	from    string // From of the initial INVITE (caller, with tag)
	to      string // To of the 2xx (callee, with tag)
	// Remote targets (RFC 3261 §12.2.1.2) and route sets from us towards
	// each side (§5.4.5.1.2: "the routeing information ... as stored").
	callerTarget, calleeTarget string
	toCaller, toCallee         []string
	// Last CSeq in each direction; calleeSeq 0: none seen.
	callerSeq, calleeSeq uint32
	released             bool
	timer                *time.Timer
	// For the calls list (calls.go).
	ch                *chain
	pass              int // which pass of the chain: 1, 2, … (leg "orig", "orig2", …)
	started, answered time.Time
	info              callInfo
}

// Dialogs returns how many INVITE dialogs are held.
func (s *SCSCF) Dialogs() int {
	s.dlgMu.Lock()
	defer s.dlgMu.Unlock()
	return len(s.dialogs)
}

// dialogKey identifies a dialog through one leg (RFC 3261 §12: Call-ID and
// both tags).
func dialogKey(callID, callerTag, calleeTag, leg string) string {
	return callID + "\x00" + callerTag + "\x00" + calleeTag + "\x00" + leg
}

// legOf returns the "leg" parameter of one of our Record-Route or Route
// values, or "".
func (s *SCSCF) legOf(v string) string {
	n, err := sip.ParseNameAddr(v)
	if err != nil {
		return ""
	}
	u, err := sip.ParseURI(n.URI)
	if err != nil || !s.Local(u) {
		return ""
	}
	leg, _ := u.Params.Get("leg")
	return leg
}

// track returns the OnResponse of an initial INVITE we record-route with rr:
// a 2xx makes the dialog (RFC 3261 §12.1).
func (s *SCSCF) track(m *sip.Message, ch *chain, rr string) func(*sip.Message, bool) {
	if m.Method != "INVITE" || rr == "" {
		return nil
	}
	req := m.Clone()
	leg := s.legOf(rr)
	started := time.Now()
	return func(r *sip.Message, local bool) {
		if local || r.StatusCode < 200 || r.StatusCode >= 300 {
			return
		}
		s.dialogUp(req, r, ch, leg, started)
	}
}

// dialogUp records a dialog from the initial INVITE and its 2xx.
func (s *SCSCF) dialogUp(req, r *sip.Message, ch *chain, leg string, started time.Time) {
	from, err1 := sip.ParseNameAddr(req.Get("From"))
	to, err2 := sip.ParseNameAddr(r.Get("To"))
	if err1 != nil || err2 != nil || from.Tag() == "" || to.Tag() == "" {
		return
	}
	key := dialogKey(req.Get("Call-ID"), from.Tag(), to.Tag(), leg)
	private := ch.private
	if terminatingCase(ch.session) {
		// The user whose contact answered, of those sharing the identity
		// (routing.go, toContacts): its sessions are its own to release.
		if c, err := sip.ParseNameAddr(r.Get("Contact")); err == nil {
			if p := s.ownerOf(canonical(ch.ruri), c.URI); p != "" {
				private = p
			}
		}
	}
	s.dlgMu.Lock()
	defer s.dlgMu.Unlock()
	d := s.dialogs[key]
	if d == nil {
		d = &dialog{key: key, session: ch.session, private: private, callID: req.Get("Call-ID"),
			from: req.Get("From"), to: r.Get("To"), ch: ch, pass: passOf(leg), started: started, answered: time.Now(),
			info: farSide(req, ch.session)}
		seq, _, _ := req.CSeq()
		d.callerSeq = uint32(seq)
		if c, err := sip.ParseNameAddr(req.Get("Contact")); err == nil {
			d.callerTarget = c.URI
		}
		if c, err := sip.ParseNameAddr(r.Get("Contact")); err == nil {
			d.calleeTarget = c.URI
		}
		// RFC 3261 §16.6 item 4, §12.1.1 — Record-Route of the 2xx: entries
		// above ours are towards the callee (nearest last), below ours towards
		// the caller (nearest first).
		rr, _ := r.List("Record-Route")
		for i, v := range rr {
			if s.legOf(v) != leg {
				continue
			}
			for j := i - 1; j >= 0; j-- {
				d.toCallee = append(d.toCallee, rr[j])
			}
			d.toCaller = append([]string(nil), rr[i+1:]...)
			break
		}
		if terminatingCase(d.session) {
			d.served = d.calleeTarget
		} else {
			d.served = d.callerTarget
		}
		s.dialogs[key] = d
		s.log.Debug("dialog recorded", "call_id", d.callID, "leg", leg)
	}
	s.expireAfter(d, r)
}

// expireAfter follows the session timer agreed in a 2xx (RFC 4028 §8: a
// proxy may remove its state when the session expires; TS 24.229
// §5.4.5.3). Caller holds dlgMu.
func (s *SCSCF) expireAfter(d *dialog, r *sip.Message) {
	v := r.Get("Session-Expires")
	if v == "" {
		v = r.Get("x")
	}
	se, err := sip.ParseSessionExpires(v)
	if err != nil || d.released {
		return
	}
	if d.timer != nil {
		d.timer.Stop()
	}
	// RFC 4028 §10 — the refresher sends its refresh at half the interval;
	// the session is over when the whole interval passes without one.
	d.timer = time.AfterFunc(time.Duration(se.Seconds)*time.Second, func() { s.dialogGone(d, "session expired") })
}

// dialogGone forgets a dialog.
func (s *SCSCF) dialogGone(d *dialog, why string) {
	s.dlgMu.Lock()
	defer s.dlgMu.Unlock()
	if s.dialogs[d.key] != d {
		return
	}
	delete(s.dialogs, d.key)
	if d.timer != nil {
		d.timer.Stop()
	}
	s.log.Debug("dialog removed", "call_id", d.callID, "why", why)
}

// inDialog handles a request in a dialog through our legs (§5.4.5.1.3,
// §5.4.5.2). reject is 481 for a dialog we are releasing. The returned
// function sees the responses.
func (s *SCSCF) inDialog(m *sip.Message, legs []string) (reject int, onResponse func(*sip.Message, bool)) {
	from, err1 := sip.ParseNameAddr(m.Get("From"))
	to, err2 := sip.ParseNameAddr(m.Get("To"))
	if err1 != nil || err2 != nil {
		return 0, nil
	}
	seq, _, _ := m.CSeq()
	callID := m.Get("Call-ID")
	type hit struct {
		d        *dialog
		byCaller bool
	}
	var hits []hit
	s.dlgMu.Lock()
	for _, leg := range legs {
		if d := s.dialogs[dialogKey(callID, from.Tag(), to.Tag(), leg)]; d != nil {
			hits = append(hits, hit{d, true})
		} else if d := s.dialogs[dialogKey(callID, to.Tag(), from.Tag(), leg)]; d != nil {
			hits = append(hits, hit{d, false})
		}
	}
	for _, h := range hits {
		if h.d.released {
			s.dlgMu.Unlock()
			return 481, nil // §5.4.5.1.3
		}
		c, cerr := sip.ParseNameAddr(m.Get("Contact"))
		if h.byCaller {
			h.d.callerSeq = max(h.d.callerSeq, uint32(seq))
			if cerr == nil && targetRefresh(m.Method) {
				h.d.callerTarget = c.URI
			}
		} else {
			h.d.calleeSeq = max(h.d.calleeSeq, uint32(seq))
			if cerr == nil && targetRefresh(m.Method) {
				h.d.calleeTarget = c.URI
			}
		}
	}
	s.dlgMu.Unlock()
	if len(hits) == 0 {
		return 0, nil
	}
	method := m.Method
	return 0, func(r *sip.Message, local bool) {
		// RFC 3261 §15.1.1 — on 481, 408 or no response to its BYE the sender
		// "MUST consider the session and the dialog terminated", so no other
		// request follows. local: the 408 made here when nothing answered
		// (§16.6 item 7); it is not sent on (RFC 4320 §4.2).
		// TS 24.229 §5.4.5.2 asks for the deletion on a 2xx only and does not
		// speak of these answers.
		// OPEN: the 500 made here for a transport error (RFC 3261 §16.9) or a
		// 503 leaves the dialog: §15.1.1 names neither. Is the session over?
		if method == "BYE" && (r.StatusCode == 481 || r.StatusCode == 408) {
			for _, h := range hits {
				s.dialogGone(h.d, "BYE answered "+strconv.Itoa(r.StatusCode))
			}
			return
		}
		if local || r.StatusCode < 200 || r.StatusCode >= 300 {
			return
		}
		for _, h := range hits {
			switch {
			case method == "BYE":
				s.dialogGone(h.d, "BYE") // §5.4.5.2
			case targetRefresh(method):
				s.dlgMu.Lock()
				if c, err := sip.ParseNameAddr(r.Get("Contact")); err == nil {
					if h.byCaller {
						h.d.calleeTarget = c.URI
					} else {
						h.d.callerTarget = c.URI
					}
				}
				s.expireAfter(h.d, r)
				s.dlgMu.Unlock()
			}
		}
	}
}

// releaseContacts releases the sessions of a user's contacts (§5.4.5.1.2).
// It runs without the subscriber locked.
//
// One SIP dialog can pass us several times in one chain, when an AS proxies
// it back (§5.4.3.2 step 13): one entry per pass, same Call-ID and tags. Only
// the first pass is released: its BYE towards the callee follows the route
// set through the AS and our later entries (RFC 3261 §16.12), and each later
// entry is removed when that BYE passes (§5.4.5.2). They are not marked
// released, or that BYE would get 481 (§5.4.5.1.3).
func (s *SCSCF) releaseContacts(private string, contacts []string, why string) {
	first := map[string]*dialog{}
	s.dlgMu.Lock()
	for _, d := range s.dialogs {
		if d.released || d.private != private {
			continue
		}
		if slices.ContainsFunc(contacts, func(c string) bool { return sip.EqualURIs(c, d.served) || sameEntity(c, d.served) }) {
			k := d.callID + "\x00" + d.from + "\x00" + d.to
			if f := first[k]; f == nil || d.pass < f.pass {
				first[k] = d
			}
		}
	}
	list := make([]*dialog, 0, len(first))
	for _, d := range first {
		d.released = true
		list = append(list, d)
	}
	s.dlgMu.Unlock()
	for _, d := range list {
		s.releaseDialog(d, why)
	}
}

// releaseDialog sends the two BYEs of §5.4.5.1.2 and forgets the dialog when
// both have a final response (any: the dialog is over for us).
func (s *SCSCF) releaseDialog(d *dialog, why string) {
	s.Counters.Released.Add(1)
	s.log.Info("releasing session", "call_id", d.callID, "why", why)
	s.dlgMu.Lock()
	calleeSeq := d.calleeSeq
	if calleeSeq == 0 {
		calleeSeq = rand.Uint32N(1 << 30) // "a random number within the valid range"
	}
	byes := []*sip.Message{
		// 1), 3) — towards the called user, as from the caller.
		s.bye(d.calleeTarget, d.toCallee, d.from, d.to, d.callID, d.callerSeq+1),
		// 2), 4) — towards the calling user, as from the callee.
		s.bye(d.callerTarget, d.toCaller, d.to, d.from, d.callID, calleeSeq+1),
	}
	s.dlgMu.Unlock()
	left := len(byes)
	done := make(chan struct{}, len(byes))
	for _, m := range byes {
		if m == nil {
			done <- struct{}{}
			continue
		}
		s.try(m, s.byeDests(m), func(*sip.Message, transport.Dest) { done <- struct{}{} })
	}
	go func() {
		for range left {
			<-done
		}
		s.dialogGone(d, "released")
	}()
}

// bye builds one BYE of §5.4.5.1.2.
func (s *SCSCF) bye(target string, routes []string, from, to, callID string, seq uint32) *sip.Message {
	if target == "" {
		return nil
	}
	m := &sip.Message{Method: "BYE", RequestURI: target}
	m.Add("Max-Forwards", "70")
	m.Add("From", from)
	m.Add("To", to)
	m.Add("Call-ID", callID)
	m.Add("CSeq", strconv.FormatUint(uint64(seq), 10)+" BYE")
	if len(routes) > 0 {
		m.SetList("Route", routes)
	}
	m.Add("Reason", `SIP;cause=480;text="Session released by the network"`)
	m.Add("Content-Length", "0")
	return m
}

// byeDests resolves the first Route entry, or the Request-URI (RFC 3261
// §16.12 loose routing; RFC 3263).
func (s *SCSCF) byeDests(m *sip.Message) []transport.Dest {
	target := m.RequestURI
	if routes, _ := m.List("Route"); len(routes) > 0 {
		if n, err := sip.ParseNameAddr(routes[0]); err == nil {
			target = n.URI
		}
	}
	u, err := sip.ParseURI(target)
	if err != nil || !u.IsSIP() {
		return nil
	}
	return s.resolve(u)
}

// endSessions releases, in the background, the sessions of contacts that no
// registration of the user binds any more. Caller holds sub.mu.
func (s *SCSCF) endSessions(sub *subscriber, gone []*binding, why string) {
	if c := sub.unbound(contactsOf(gone)); len(c) > 0 {
		go s.releaseContacts(sub.private, c, why)
	}
}

// contactsOf lists the contact URIs of bindings.
func contactsOf(list []*binding) []string {
	var out []string
	for _, b := range list {
		out = append(out, b.contact.URI)
	}
	return out
}

// unbound keeps the contacts no registration of the user still binds.
func (sub *subscriber) unbound(contacts []string) []string {
	var out []string
	for _, c := range contacts {
		bound := false
		for _, r := range sub.regs {
			for _, b := range r.bindings {
				bound = bound || strings.EqualFold(b.contact.URI, c) || sip.EqualURIs(b.contact.URI, c)
			}
		}
		if !bound {
			out = append(out, c)
		}
	}
	return out
}
