package ecscf

import (
	"errors"
	"math/rand/v2"
	"slices"
	"sort"
	"strconv"
	"time"

	"vectorcore-ims/internal/proxy"
	"vectorcore-ims/internal/sip"
	"vectorcore-ims/internal/transport"
	"vectorcore-ims/internal/txn"
)

// Call state: TS 24.229 §5.11.2 step 10 — the E-CSCF saves the Contact,
// CSeq and Record-Route of an INVITE "such that the E-CSCF is able to release
// the session if needed". A call is forgotten when a BYE through us is
// answered, when its session timer runs out (RFC 4028 §8), or after
// calls.forget_after.
//
// OPEN: §5.11.2 names no event that makes the E-CSCF release a call. Here
// only the operator does, through the API (calls.admin_release).

var (
	ErrNotAllowed = errors.New("calls.admin_release is false")
	ErrNoCall     = errors.New("no such call")
)

// callStart is what an initial INVITE leaves for its 2xx.
type callStart struct {
	req     *sip.Message // as sent on, before the hop's changes
	urn     string
	icid    string
	origIOI string
}

// dialog is one emergency call.
type dialog struct {
	id      string // names the call in the API
	key     string
	urn     string
	icid    string
	origIOI string
	callID  string
	from    string // From of the INVITE: the phone, with tag
	to      string // To of the 2xx: the PSAP side, with tag
	ueTag   string
	started time.Time
	// Remote targets (RFC 3261 §12.2.1.2) and route sets from us towards
	// each side.
	ueTarget, psapTarget string
	toUE, toPSAP         []string
	ueSeq, psapSeq       uint32 // last CSeq each way; psapSeq 0: none seen
	released             bool
	expiry, limit        *time.Timer
}

// Call is one call, for the API.
type Call struct {
	ID       string
	CallID   string
	URN      string
	From     string
	PSAP     string // the PSAP side's Contact
	Started  time.Time
	Released bool
}

func dialogKey(callID, ueTag, psapTag string) string {
	return callID + "\x00" + ueTag + "\x00" + psapTag
}

// Calls lists the calls held, oldest first.
func (e *ECSCF) Calls() []Call {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]Call, 0, len(e.dialogs))
	for _, d := range e.dialogs {
		out = append(out, Call{ID: d.id, CallID: d.callID, URN: d.urn, From: d.from, PSAP: d.psapTarget,
			Started: d.started, Released: d.released})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Started.Before(out[j].Started) })
	return out
}

// isOurs reports one of our Record-Route or Route values.
func (e *ECSCF) isOurs(v string) bool {
	n, err := sip.ParseNameAddr(v)
	if err != nil {
		return false
	}
	u, err := sip.ParseURI(n.URI)
	return err == nil && e.Local(u)
}

// dialogUp records a call from its INVITE and 2xx (RFC 3261 §12.1).
func (e *ECSCF) dialogUp(c *callStart, r *sip.Message) {
	from, err1 := sip.ParseNameAddr(c.req.Get("From"))
	to, err2 := sip.ParseNameAddr(r.Get("To"))
	if err1 != nil || err2 != nil || from.Tag() == "" || to.Tag() == "" {
		return
	}
	key := dialogKey(c.req.Get("Call-ID"), from.Tag(), to.Tag())
	e.mu.Lock()
	defer e.mu.Unlock()
	d := e.dialogs[key]
	if d == nil {
		e.Answered.Add(1)
		d = &dialog{id: "c" + sip.NewTag(), key: key, urn: c.urn, icid: c.icid, origIOI: c.origIOI,
			callID: c.req.Get("Call-ID"), from: c.req.Get("From"), to: r.Get("To"), ueTag: from.Tag(), started: time.Now()}
		seq, _, _ := c.req.CSeq()
		d.ueSeq = uint32(seq)
		if n, err := sip.ParseNameAddr(c.req.Get("Contact")); err == nil {
			d.ueTarget = n.URI
		}
		if n, err := sip.ParseNameAddr(r.Get("Contact")); err == nil {
			d.psapTarget = n.URI
		}
		// RFC 3261 §16.6 item 4, §12.1.1 — in the 2xx, entries above ours lead
		// to the PSAP (nearest last), below ours to the phone (nearest first).
		rr, _ := r.List("Record-Route")
		for i, v := range rr {
			if !e.isOurs(v) {
				continue
			}
			for j := i - 1; j >= 0; j-- {
				d.toPSAP = append(d.toPSAP, rr[j])
			}
			d.toUE = append([]string(nil), rr[i+1:]...)
			break
		}
		d.limit = time.AfterFunc(e.cfg().ForgetAfter, func() { e.dialogGone(d, "calls.forget_after") })
		e.dialogs[key] = d
		e.log.Info("emergency call answered", "call", d.id, "urn", d.urn, "call_id", d.callID)
	}
	e.expireAfter(d, r)
}

// expireAfter follows the session timer agreed in a 2xx (RFC 4028 §8, §10:
// the session is over when the interval passes without a refresh). Caller
// holds mu.
func (e *ECSCF) expireAfter(d *dialog, r *sip.Message) {
	v := r.Get("Session-Expires")
	if v == "" {
		v = r.Get("x") // RFC 4028 §4 compact form
	}
	se, err := sip.ParseSessionExpires(v)
	if err != nil || d.released {
		return
	}
	if d.expiry != nil {
		d.expiry.Stop()
	}
	d.expiry = time.AfterFunc(time.Duration(se.Seconds)*time.Second, func() { e.dialogGone(d, "session expired") })
}

// dialogGone forgets a call.
func (e *ECSCF) dialogGone(d *dialog, why string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.dialogs[d.key] != d {
		return
	}
	delete(e.dialogs, d.key)
	for _, t := range []*time.Timer{d.expiry, d.limit} {
		if t != nil {
			t.Stop()
		}
	}
	e.log.Info("emergency call ended", "call", d.id, "why", why, "call_id", d.callID)
}

// targetRefresh reports a method that updates the remote target (RFC 3261
// §12.2; RFC 3311 §5.1 UPDATE).
func targetRefresh(method string) bool { return method == "INVITE" || method == "UPDATE" }

// subsequent handles a request inside a dialog: forwarded on its Route
// (RFC 3261 §16.12). For a call we hold: 481 while it is released, the
// state updated, and the §5.11.2 changes to responses towards the phone.
func (e *ECSCF) subsequent(m *sip.Message) proxy.Decision {
	from, _ := sip.ParseNameAddr(m.Get("From"))
	to, _ := sip.ParseNameAddr(m.Get("To"))
	callID := m.Get("Call-ID")
	byUE := true
	e.mu.Lock()
	d := e.dialogs[dialogKey(callID, from.Tag(), to.Tag())]
	if d == nil {
		d, byUE = e.dialogs[dialogKey(callID, to.Tag(), from.Tag())], false
	}
	if d != nil {
		if d.released && m.Method != "ACK" {
			e.mu.Unlock()
			return proxy.Decision{Reject: 481, Why: "call being released"}
		}
		seq, _, _ := m.CSeq()
		c, cerr := sip.ParseNameAddr(m.Get("Contact"))
		if byUE {
			d.ueSeq = max(d.ueSeq, uint32(seq))
			if cerr == nil && targetRefresh(m.Method) {
				d.ueTarget = c.URI
			}
		} else {
			d.psapSeq = max(d.psapSeq, uint32(seq))
			if cerr == nil && targetRefresh(m.Method) {
				d.psapTarget = c.URI
			}
		}
	}
	e.mu.Unlock()
	dec := e.forward(m)
	if d == nil || dec.Reject != 0 {
		return dec
	}
	method := m.Method
	dec.OnResponse = func(r *sip.Message, local bool) {
		if local {
			return
		}
		if byUE {
			// §5.11.2 — responses "related to a UE-originated dialog" on their
			// way to the phone.
			// OPEN: the clause does not say whether that covers responses to
			// requests the PSAP sends; it is applied to responses that go to
			// the phone only.
			e.toUE(r, d.icid, d.origIOI, true)
		}
		switch {
		case method == "BYE" && (r.StatusCode < 300 || r.StatusCode == 481):
			e.dialogGone(d, "BYE")
		case targetRefresh(method) && r.StatusCode >= 200 && r.StatusCode < 300:
			e.mu.Lock()
			if c, err := sip.ParseNameAddr(r.Get("Contact")); err == nil {
				if byUE {
					d.psapTarget = c.URI
				} else {
					d.ueTarget = c.URI
				}
			}
			e.expireAfter(d, r)
			e.mu.Unlock()
		}
	}
	return dec
}

// Release ends a call with a BYE to each side, built from the saved state
// (§5.11.2 step 10; as the S-CSCF does in §5.4.5.1.2). The call is
// forgotten when both BYEs have a final response or have failed.
func (e *ECSCF) Release(id string) error {
	if !e.cfg().AdminRelease {
		return ErrNotAllowed
	}
	e.mu.Lock()
	var d *dialog
	for _, x := range e.dialogs {
		if x.id == id {
			d = x
		}
	}
	if d == nil || d.released || e.layer == nil {
		e.mu.Unlock()
		return ErrNoCall
	}
	d.released = true
	psapSeq := d.psapSeq
	if psapSeq == 0 {
		psapSeq = rand.Uint32N(1 << 30) // §5.4.5.1.2: a random number within the valid range
	}
	byes := []*sip.Message{
		bye(d.psapTarget, d.toPSAP, d.from, d.to, d.callID, d.ueSeq+1),
		bye(d.ueTarget, d.toUE, d.to, d.from, d.callID, psapSeq+1),
	}
	e.mu.Unlock()
	e.Released.Add(1)
	e.log.Info("releasing emergency call", "call", d.id, "call_id", d.callID)
	done := make(chan struct{}, len(byes))
	for _, m := range byes {
		e.try(m, e.dests(m), func() { done <- struct{}{} })
	}
	go func() {
		for range byes {
			<-done
		}
		e.dialogGone(d, "released")
	}()
	return nil
}

// bye builds one BYE of a release.
//
// OPEN: no Reason header field: no clause gives the E-CSCF one for a
// release by the operator (RFC 3326 makes it optional).
func bye(target string, routes []string, from, to, callID string, seq uint32) *sip.Message {
	m := &sip.Message{Method: "BYE", RequestURI: target}
	m.Add("Max-Forwards", "70")
	m.Add("From", from)
	m.Add("To", to)
	m.Add("Call-ID", callID)
	m.Add("CSeq", strconv.FormatUint(uint64(seq), 10)+" BYE")
	if len(routes) > 0 {
		m.SetList("Route", slices.Clone(routes))
	}
	m.Add("Content-Length", "0")
	return m
}

// dests resolves the first Route entry, or the Request-URI (RFC 3261 §16.12;
// RFC 3263).
func (e *ECSCF) dests(m *sip.Message) []transport.Dest {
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
	var out []transport.Dest
	for _, a := range e.resolve(u) {
		out = append(out, transport.Dest{Network: a.Network, Addr: a.Addr})
	}
	return out
}

// try sends a request to each address in turn until one gives a final
// response other than 503 (RFC 3263 §4.3), then calls done.
func (e *ECSCF) try(m *sip.Message, dests []transport.Dest, done func()) {
	if len(dests) == 0 || m.RequestURI == "" {
		done()
		return
	}
	next := func() { e.try(m, dests[1:], done) }
	out := m.Clone()
	out.Prepend("Via", e.layer.Via(dests[0], sip.NewBranch()).String())
	_, err := e.layer.Send(out, dests[0], e.cfg().Timers, txn.Callbacks{
		Response: func(r *sip.Message) {
			switch {
			case r.StatusCode == 503:
				next()
			case r.StatusCode >= 200:
				done()
			}
		},
		Failed: func(error) { next() },
	})
	if err != nil {
		next()
	}
}
