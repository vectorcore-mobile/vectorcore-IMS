package b2bua

import (
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"hash"
	"strconv"
	"strings"
	"time"

	"vectorcore-ims/internal/sip"
	"vectorcore-ims/internal/transport"
	"vectorcore-ims/internal/txn"
)

func atoi(s string) (int, error) { return strconv.Atoi(strings.TrimSpace(s)) }
func itoa(n int) string          { return strconv.Itoa(n) }

// retransmitter resends a response with the 2xx pattern of RFC 3261
// §13.3.1.4 (also RFC 3262 §3 for a reliable 1xx): from T1, doubling up to
// T2, for 64*T1; then timeout runs, if set.
type retransmitter struct{ t *time.Timer }

func (r *retransmitter) stop() {
	if r != nil && r.t != nil {
		r.t.Stop()
	}
}

func (c *Call) retransmit(t txn.Timers, send func(), timeout func()) *retransmitter {
	r := &retransmitter{}
	end := 64 * t.T1
	interval, at := t.T1, time.Duration(0)
	var tick func()
	schedule := func() {
		wait := min(interval, end-at)
		at += wait
		r.t = c.after(wait, tick)
	}
	tick = func() {
		if at >= end {
			if timeout != nil {
				timeout()
			}
			return
		}
		send()
		interval = min(2*interval, t.T2)
		schedule()
	}
	schedule()
	return r
}

// ackWait is a 2xx to an INVITE sent on a leg, resent until its ACK. The
// ACK is passed on to the other leg for the INVITE sent there.
type ackWait struct {
	cseq     uint32
	rt       *retransmitter
	other    *Leg
	otherSeq uint32
}

func (a *ackWait) stop() { a.rt.stop() }

// waitAck starts the 2xx retransmission on leg l. RFC 3261 §13.3.1.4 — no
// ACK within 64*T1: the session is ended with a BYE.
func (c *Call) waitAck(l *Leg, cseq uint32, resend func(), other *Leg, otherSeq uint32, _ *sip.Message) {
	if old := c.acks[l]; old != nil {
		old.stop()
	}
	a := &ackWait{cseq: cseq, other: other, otherSeq: otherSeq}
	a.rt = c.retransmit(l.Side.Timers, resend, func() {
		if c.acks[l] != a {
			return
		}
		delete(c.acks, l)
		c.sendAck(other, otherSeq, nil)
		c.release("no ACK")
	})
	c.acks[l] = a
}

// ack is an ACK for a 2xx we sent (the transaction layer keeps the others).
func (c *Call) ack(s *Side, m *sip.Message) {
	l, _, _ := c.legOf(s, m)
	if l == nil {
		return
	}
	n, _, _ := m.CSeq()
	a := c.acks[l]
	if a == nil || a.cseq != n {
		return // a repeated ACK, or for nothing we sent
	}
	a.stop()
	delete(c.acks, l)
	c.sendAck(a.other, a.otherSeq, m)
}

// sendAck sends the ACK for a 2xx on leg l (RFC 3261 §13.2.2.4): a request
// of the dialog with the INVITE's CSeq, not a transaction. The body of in
// (an answer to an offer in the 2xx) crosses.
func (c *Call) sendAck(l *Leg, cseq uint32, in *sip.Message) {
	out := c.dialogRequest(l, "ACK", cseq, in)
	if in != nil {
		if code := c.e.h.Relay(c, in, out, l); code >= 300 {
			c.e.log.Info("b2bua: ACK changed by the role refused; sent as is")
		}
	}
	dests := c.dests(l)
	if len(dests) == 0 {
		c.e.log.Warn("b2bua: no address for ACK", "target", l.target)
		return
	}
	via := l.Side.Layer.Via(dests[0], sip.NewBranch())
	out.Prepend("Via", via.String())
	b := out.Bytes()
	c.sentAck[l] = b
	l.Side.Wire.Send(dests[0], b, func(error) {})
}

// dialogRequest builds a request inside the dialog of leg l (RFC 3261
// §12.2.1.1), with the header fields of in that are not ours.
func (c *Call) dialogRequest(l *Leg, method string, cseq uint32, in *sip.Message) *sip.Message {
	out := &sip.Message{Method: method, RequestURI: l.target}
	for _, r := range l.routeSet {
		out.Add("Route", r)
	}
	mf := "70"
	if in != nil {
		mf = maxForwards(in)
	}
	out.Add("Max-Forwards", mf)
	out.Add("From", withTag(l.LocalURI, l.LocalTag))
	out.Add("To", withTag(l.RemoteURI, l.RemoteTag))
	out.Add("Call-ID", l.CallID)
	out.Add("CSeq", itoa(int(cseq))+" "+method)
	if targetRefresh(method) || creating(method) {
		// RFC 3261 §14.1, RFC 3311 §5.1, RFC 6665 §4.1.2.1 and §4.2.2,
		// RFC 3515 §2.4.1 (REFER: a single Contact).
		out.Add("Contact", "<"+l.Side.Contact+">")
	}
	if in != nil {
		copyHeaders(in, out)
	}
	return out
}

// dests is where a request of leg l goes: its first Route or its target.
func (c *Call) dests(l *Leg) []transport.Dest {
	next := l.target
	if len(l.routeSet) > 0 {
		n, err := sip.ParseNameAddr(l.routeSet[0])
		if err != nil {
			return nil
		}
		next = n.URI
	}
	u, err := sip.ParseURI(next)
	if err != nil || !u.IsSIP() {
		return nil
	}
	return c.e.cfg.Resolve(l.Side, u)
}

// legOf finds the leg a request inside a dialog came on, its pair, and the
// other leg.
func (c *Call) legOf(s *Side, m *sip.Message) (from *Leg, p *pair, to *Leg) {
	fromTag, toTag := tagOf(m.Get("From")), tagOf(m.Get("To"))
	id := m.Get("Call-ID")
	for _, x := range c.pairs {
		switch {
		case s == x.a.Side && id == x.a.CallID && x.a.RemoteTag == fromTag && x.a.LocalTag == toTag:
			return x.a, x, x.b
		case s == x.b.Side && id == x.b.CallID && x.b.RemoteTag == fromTag && x.b.LocalTag == toTag:
			return x.b, x, x.a
		}
	}
	return nil, nil, nil
}

func tagOf(v string) string {
	n, err := sip.ParseNameAddr(v)
	if err != nil {
		return ""
	}
	return n.Tag()
}

// pending is a request inside a dialog relayed to the other leg.
type pending struct {
	tx         *txn.Server
	client     *txn.Client
	from       *Leg
	to         *Leg
	pair       *pair
	heard      bool
	cancel     bool
	cancelSent bool
	answerd    bool
}

// inDialog handles a request inside a dialog (RFC 3261 §12.2.2).
func (c *Call) inDialog(s *Side, tx *txn.Server) {
	m := tx.Req
	from, p, to := c.legOf(s, m)
	if from == nil {
		// RFC 6665 §4.1.2.4 — a NOTIFY may come before the 2xx.
		if np := c.notifyPair(s, m); np != nil {
			from, p, to = np.b, np, np.a
		}
	}
	if from == nil || c.confirmed != nil && p != c.confirmed {
		tx.Reply(481)
		return
	}
	n, _, err := m.CSeq()
	if err != nil {
		tx.Reply(400)
		return
	}
	// RFC 3261 §12.2.2 — a CSeq lower than the last one is out of order.
	if from.remoteSeq != 0 && n <= from.remoteSeq {
		tx.Reply(500)
		return
	}
	from.remoteSeq = n
	switch m.Method {
	case "BYE":
		c.bye(tx, from, p, to)
		return
	case "PRACK":
		c.prack(tx, from, p, to)
		return
	case "INVITE":
		// RFC 3261 §14.2 — one INVITE at a time in a dialog: 491.
		if c.inviting[p] {
			tx.Reply(491)
			return
		}
		if c.confirmed == nil {
			tx.Reply(491) // OPEN: a re-INVITE in an early dialog is not relayed
			return
		}
	}
	c.relay(tx, from, p, to)
}

// relay sends a request received on leg from as a new one on leg to and
// passes the final response back.
func (c *Call) relay(tx *txn.Server, from *Leg, p *pair, to *Leg) {
	m := tx.Req
	to.localSeq++
	out := c.dialogRequest(to, m.Method, to.localSeq, m)
	c.e.translateDialogs(from.Side, out)
	if code := c.e.h.Relay(c, m, out, to); code >= 300 {
		tx.Reply(code)
		return
	}
	pd := &pending{tx: tx, from: from, to: to, pair: p}
	if m.Method == "INVITE" {
		c.inviting[p] = true
	}
	if !c.sendPending(pd, out, c.dests(to)) {
		c.inviting[p] = false
		tx.Reply(503) // RFC 3261 §8.1.3.1 — a transport error, as from a UA that cannot send
	}
}

func (c *Call) sendPending(pd *pending, out *sip.Message, dests []transport.Dest) bool {
	for i, d := range dests {
		req := out.Clone()
		via := pd.to.Side.Layer.Via(d, sip.NewBranch())
		req.Prepend("Via", via.String())
		rest := dests[i+1:]
		var cl *txn.Client
		cl, err := pd.to.Side.Layer.Send(req, d, pd.to.Side.Timers, txn.Callbacks{
			Response: func(r *sip.Message) { c.post(func() { c.pendingResponse(pd, cl, r) }) },
			Failed: func(error) {
				c.post(func() {
					if pd.client == cl && !pd.answerd && !c.sendPending(pd, out, rest) {
						c.pendingFailed(pd, 408)
					}
				})
			},
		})
		if err == nil {
			pd.client = cl
			c.pendings[pd] = struct{}{}
			return true
		}
	}
	return false
}

// pendingFailed: no response or a transport error. RFC 3261 §12.2.1.2 — a
// 408 or 481 to a request inside a dialog ends the dialog.
func (c *Call) pendingFailed(pd *pending, code int) {
	delete(c.pendings, pd)
	if pd.tx.Req.Method == "INVITE" {
		c.inviting[pd.pair] = false
	}
	pd.tx.Reply(code)
	if pd.tx.Req.Method == "NOTIFY" {
		c.notified(pd.tx.Req, 0)
	}
	if pd.tx.Req.Method != "BYE" && c.confirmed == pd.pair {
		c.release("no response inside the dialog")
	}
}

func (c *Call) pendingResponse(pd *pending, cl *txn.Client, r *sip.Message) {
	code := r.StatusCode
	_, method, _ := r.CSeq()
	if pd.answerd {
		// A repeated 2xx to a re-INVITE: our ACK again.
		if method == "INVITE" && code >= 200 && code < 300 {
			if b := c.sentAck[pd.to]; b != nil {
				if d := c.dests(pd.to); len(d) > 0 {
					pd.to.Side.Wire.Send(d[0], b, func(error) {})
				}
			}
		}
		return
	}
	if code < 200 {
		pd.heard = true
		if pd.cancel {
			c.cancelPending(pd)
		}
		// RFC 3262 §4 — a reliable 1xx to our re-INVITE is acknowledged
		// here. OPEN: 1xx to a re-INVITE are not relayed.
		if method == "INVITE" && hasOption(r.Get("Require"), "100rel") {
			c.prackHere(pd.to, r)
		}
		return
	}
	pd.answerd = true
	delete(c.pendings, pd)
	if method == "INVITE" {
		c.inviting[pd.pair] = false
	}
	out := sip.NewResponse(pd.tx.Req, code, pd.from.LocalTag)
	out.Reason = r.Reason
	if code < 300 && (targetRefresh(method) || creating(method)) {
		// RFC 3261 §12.2.1.2 and §12.2.2 — the target is refreshed on
		// success; our Contact goes back (RFC 6665 §4.2.1.1, RFC 3515
		// §2.4.2: a 2xx to SUBSCRIBE or REFER carries one too).
		if t := remote(r); t != "" {
			pd.to.target = t
		}
		if t := remote(pd.tx.Req); t != "" {
			pd.from.target = t
		}
		out.Add("Contact", "<"+pd.from.Side.Contact+">")
	}
	copyHeaders(r, out)
	c.e.h.Relay(c, r, out, pd.from)
	pd.tx.Respond(out)
	switch {
	case method == "NOTIFY":
		c.notified(pd.tx.Req, code)
	case (method == "SUBSCRIBE" || method == "REFER") && code < 300:
		c.subscribed(pd.tx.Req, r)
	}
	if method == "INVITE" && code < 300 {
		n, _, _ := pd.tx.Req.CSeq()
		rn, _, _ := r.CSeq()
		c.waitAck(pd.from, n, func() { pd.tx.Respond(out) }, pd.to, rn, r)
	}
	if code == 408 || code == 481 {
		if method != "BYE" && c.confirmed == pd.pair {
			c.release("dialog gone (" + itoa(code) + ")")
		}
	}
}

// cancelPending cancels a relayed re-INVITE once it was heard (RFC 3261
// §9.1).
func (c *Call) cancelPending(pd *pending) {
	if pd.client == nil || pd.cancelSent {
		return
	}
	pd.cancelSent = true
	cancel := txn.CancelFor(pd.client.Request())
	_, _ = pd.to.Side.Layer.Send(cancel, pd.client.Dest(), pd.to.Side.Timers, txn.Callbacks{
		Response: func(*sip.Message) {}, Failed: func(error) {}})
}

// cancelledReinvite: CANCEL for a re-INVITE we relayed. The re-INVITE gets
// 487 when the other side answers the CANCEL'd one (§9.2).
func (c *Call) cancelledReinvite(inv *txn.Server) {
	for pd := range c.pendings {
		if pd.tx == inv {
			pd.cancel = true
			if pd.heard {
				c.cancelPending(pd)
			}
		}
	}
}

// prackHere acknowledges a reliable 1xx ourselves (RFC 3262 §7.2).
func (c *Call) prackHere(l *Leg, r *sip.Message) {
	n, m, _ := r.CSeq()
	rseq := strings.TrimSpace(r.Get("RSeq"))
	if rseq == "" {
		return
	}
	l.localSeq++
	out := c.dialogRequest(l, "PRACK", l.localSeq, nil)
	out.Add("RAck", rseq+" "+itoa(int(n))+" "+m)
	c.sendOwn(l, out)
}

// sendOwn sends a request made here; its response is not wanted.
func (c *Call) sendOwn(l *Leg, out *sip.Message) {
	for _, d := range c.dests(l) {
		req := out.Clone()
		via := l.Side.Layer.Via(d, sip.NewBranch())
		req.Prepend("Via", via.String())
		if _, err := l.Side.Layer.Send(req, d, l.Side.Timers, txn.Callbacks{
			Response: func(*sip.Message) {}, Failed: func(error) {}}); err == nil {
			return
		}
	}
}

// request sends a request made here (BYE) on leg l.
func (c *Call) request(l *Leg, method string, in *sip.Message, _ func(*sip.Message)) {
	l.localSeq++
	out := c.dialogRequest(l, method, l.localSeq, in)
	c.sendOwn(l, out)
}

// prack relays a PRACK from the A leg for a reliable 1xx we sent (RFC 3262
// §3): our RSeq is mapped back to the B side's.
func (c *Call) prack(tx *txn.Server, from *Leg, p *pair, to *Leg) {
	parts := strings.Fields(tx.Req.Get("RAck"))
	if !from.isA || len(parts) != 3 {
		tx.Reply(481)
		return
	}
	rseq, err := atoi(parts[0])
	got, ok := from.reliableOut[uint32(rseq)]
	if err != nil || !ok || got.pair != p {
		tx.Reply(481) // RFC 3262 §3 — no matching unacknowledged response
		return
	}
	if rt := c.reliable[uint32(rseq)]; rt != nil {
		rt.stop()
		delete(c.reliable, uint32(rseq))
	}
	delete(from.reliableOut, uint32(rseq))
	to.localSeq++
	out := c.dialogRequest(to, "PRACK", to.localSeq, tx.Req)
	out.Add("RAck", itoa(int(got.rseq))+" "+itoa(int(got.cseq))+" INVITE")
	if code := c.e.h.Relay(c, tx.Req, out, to); code >= 300 {
		tx.Reply(code)
		return
	}
	pd := &pending{tx: tx, from: from, to: to, pair: p}
	if !c.sendPending(pd, out, c.dests(to)) {
		tx.Reply(503)
	}
}

// bye: 200 here, BYE on the other leg, the call ends (RFC 3261 §15.1.2).
// Before the A leg's INVITE is answered, a BYE from the caller acts as a
// CANCEL.
func (c *Call) bye(tx *txn.Server, from *Leg, p *pair, to *Leg) {
	tx.Reply(200)
	if c.confirmed == nil {
		if from.isA {
			c.cancelled()
			return
		}
		// The callee left an early dialog: it is gone; others may answer.
		c.pairs = removePair(c.pairs, p)
		return
	}
	for pd := range c.pendings {
		// RFC 3261 §15.1.2 — requests still open on the dialog get 487.
		pd.tx.Reply(487)
	}
	if a := c.acks[from]; a != nil {
		// Our 2xx on this leg was never acknowledged: the other leg gets
		// its ACK before the BYE (RFC 3261 §13.2.2.4).
		c.sendAck(a.other, a.otherSeq, nil)
	}
	in := tx.Req
	c.request(to, "BYE", in, nil)
	c.end("BYE from the " + from.Side.Name + " side")
}

func removePair(ps []*pair, p *pair) []*pair {
	out := ps[:0]
	for _, x := range ps {
		if x != p {
			out = append(out, x)
		}
	}
	return out
}

// withCredentials is the request again with an answer to the challenge in
// r (RFC 3261 §22.2): the same Call-ID, From and To, CSeq one higher.
// Digest of RFC 2617 with MD5 or SHA-256 (RFC 8760); qop "auth" or none.
// It returns nil when the challenge cannot be answered.
func withCredentials(req, r *sip.Message, cred *Credentials, l *Leg) *sip.Message {
	chName, auName := "WWW-Authenticate", "Authorization"
	if r.StatusCode == 407 {
		chName, auName = "Proxy-Authenticate", "Proxy-Authorization"
	}
	ch := r.Get(chName)
	scheme, parts := sip.DigestParams(ch)
	if !strings.EqualFold(scheme, "Digest") || parts == nil {
		return nil
	}
	realm, nonce := sip.DigestGet(ch, "realm"), sip.DigestGet(ch, "nonce")
	opaque, algo := sip.DigestGet(ch, "opaque"), sip.DigestGet(ch, "algorithm")
	var h func() hash.Hash
	switch strings.ToUpper(algo) {
	case "", "MD5":
		h = md5.New
	case "SHA-256":
		h = sha256.New
	default:
		return nil // -sess and others: OPEN, not answered
	}
	qop := ""
	if q := sip.DigestGet(ch, "qop"); q != "" {
		if !hasOption(q, "auth") {
			return nil // auth-int: not answered
		}
		qop = "auth"
	}
	if nonce == "" {
		return nil
	}
	H := func(s string) string { x := h(); x.Write([]byte(s)); return hex.EncodeToString(x.Sum(nil)) }
	uri := req.RequestURI
	ha1 := H(cred.User + ":" + realm + ":" + cred.Password)
	ha2 := H(req.Method + ":" + uri)
	nc, cnonce := "00000001", sip.NewTag()
	resp := H(ha1 + ":" + nonce + ":" + ha2)
	if qop != "" {
		resp = H(ha1 + ":" + nonce + ":" + nc + ":" + cnonce + ":" + qop + ":" + ha2)
	}
	v := `Digest username="` + cred.User + `", realm="` + realm + `", nonce="` + nonce + `", uri="` + uri +
		`", response="` + resp + `"`
	if algo != "" {
		v += ", algorithm=" + algo
	}
	if opaque != "" {
		v += `, opaque="` + opaque + `"`
	}
	if qop != "" {
		v += ", qop=" + qop + ", nc=" + nc + `, cnonce="` + cnonce + `"`
	}
	out := req.Clone()
	out.Del(auName)
	out.Add(auName, v)
	n, method, _ := req.CSeq()
	l.localSeq = n + 1
	out.Set("CSeq", itoa(int(n+1))+" "+method)
	return out
}
