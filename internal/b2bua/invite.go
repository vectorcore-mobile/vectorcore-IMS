package b2bua

import (
	"slices"
	"strings"
	"time"

	"vectorcore-ims/internal/sip"
	"vectorcore-ims/internal/transport"
	"vectorcore-ims/internal/txn"
)

// newBLeg makes the B leg's own identity: a new Call-ID and From tag, the
// A leg's From and To URIs (the role may change them in Relay).
func (c *Call) newBLeg() *Leg {
	m := c.tx.Req
	n, _, _ := m.CSeq()
	return &Leg{Side: c.d.Side, CallID: sip.NewTag(), LocalTag: sip.NewTag(),
		LocalURI: withoutTag(m.Get("From")), RemoteURI: withoutTag(m.Get("To")), localSeq: n}
}

// start handles an INVITE outside a dialog: the B leg's INVITE is built once
// and sent to the targets in turn.
func (c *Call) start() {
	if c.tx.CancelledEarly() {
		c.tx.Reply(487)
		c.end("cancelled")
		return
	}
	if c.d.Hold != nil {
		c.hold()
		return
	}
	c.firstRequest()
}

// standalone handles a request outside a dialog other than INVITE: one
// transaction on each leg (RFC 3261 §8).
func (c *Call) standalone() { c.firstRequest() }

func (c *Call) firstRequest() {
	m := c.tx.Req
	b := c.newBLeg()
	out := &sip.Message{Method: m.Method, RequestURI: m.RequestURI}
	out.Add("Max-Forwards", maxForwards(m))
	out.Add("From", withTag(b.LocalURI, b.LocalTag))
	out.Add("To", b.RemoteURI)
	out.Add("Call-ID", b.CallID)
	out.Add("CSeq", itoa(int(b.localSeq))+" "+m.Method)
	if creating(m.Method) {
		out.Add("Contact", "<"+b.Side.Contact+">")
	}
	copyHeaders(m, out)
	// RFC 3891 — an INVITE with Replaces names a dialog that may pass
	// through us: its IDs as the other side knows them.
	c.e.translateDialogs(c.aSide, out)
	if code := c.e.h.Relay(c, m, out, b); code >= 300 {
		c.final = true
		c.reply(code, nil)
		c.end("refused by the role")
		return
	}
	// The role may have changed From or To (e.g. hiding a host name).
	b.LocalURI, b.RemoteURI = withoutTag(out.Get("From")), withoutTag(out.Get("To"))
	c.bInvite = out
	c.bLeg = b
	c.e.index(legKey(b.Side, b.CallID, ""), c)
	c.try()
}

// try sends the B leg's request to the current target and address.
func (c *Call) try() {
	for c.next < len(c.d.Targets) {
		t := c.d.Targets[c.next]
		if c.dest >= len(t.Dests) {
			c.tried(0)
			c.next, c.dest, c.authDone = c.next+1, 0, false
			continue
		}
		req := c.bInvite.Clone()
		if t.RequestURI != "" {
			req.RequestURI = t.RequestURI
		}
		req.Del("Route")
		for _, r := range t.Route {
			req.Add("Route", r)
		}
		if c.send(req, t.Dests[c.dest], t.Wait) {
			return
		}
		c.dest++
	}
	c.noTarget()
}

// send starts the B leg's client transaction. It reports false if it could
// not be sent.
func (c *Call) send(req *sip.Message, d transport.Dest, wait time.Duration) bool {
	via := c.d.Side.Layer.Via(d, sip.NewBranch())
	req.Del("Via")
	req.Prepend("Via", via.String())
	var cl *txn.Client
	cl, err := c.d.Side.Layer.Send(req, d, c.d.Side.Timers, txn.Callbacks{
		Response: func(r *sip.Message) { c.post(func() { c.bResponse(cl, r) }) },
		Failed:   func(error) { c.post(func() { c.bFailed(cl) }) },
	})
	if err != nil {
		c.e.log.Warn("b2bua: request not sent", "to", d.Addr, "err", err)
		return false
	}
	c.client, c.heard, c.sentReq = cl, false, req
	if c.waitT != nil {
		c.waitT.Stop()
	}
	if wait > 0 {
		c.waitT = c.after(wait, func() {
			if c.client == cl && !c.anyResponse {
				// No response at all: given up without a CANCEL (RFC 3261
				// §9.1 allows none before a provisional). The transaction
				// stays: a 2xx it still brings while the call lasts is
				// acknowledged and ended. After the call ended there is no
				// ACK, and the target ends the session itself (RFC 3261
				// §13.3.1.4).
				c.client = nil
				c.giveUp()
			}
		})
	}
	c.anyResponse = false
	return true
}

func (c *Call) bFailed(cl *txn.Client) {
	if cl != c.client {
		return
	}
	c.client = nil
	c.giveUp()
}

// giveUp moves on after no response or a transport error.
func (c *Call) giveUp() {
	if c.final {
		c.end("cancelled")
		return
	}
	if c.cancel {
		c.finalToA(487, nil)
		return
	}
	c.dest++
	c.try()
}

func (c *Call) tried(code int) {
	if c.d.Tried != nil {
		c.d.Tried(c.next, code)
	}
}

// noTarget: every target was tried. The last final response a target gave
// goes back; without one, 504 (as TS 24.229 §5.10.2.1 for an IBCF that
// "fails to forward ... to any entry point").
func (c *Call) noTarget() {
	if c.final {
		c.end("no target")
		return
	}
	if c.last != nil {
		c.relayFinal(c.last)
		return
	}
	c.finalToA(504, nil)
}

func (c *Call) bResponse(cl *txn.Client, r *sip.Message) {
	_, method, _ := r.CSeq()
	if cl != c.client {
		if p := c.confirmed; p != nil && method == "INVITE" && r.StatusCode < 300 && tagOf(r.Get("To")) == p.b.RemoteTag {
			// The 2xx again (RFC 3261 §13.2.2.4): our ACK again, if the A
			// leg has acknowledged already; until then it waits.
			if b := c.sentAck[p.b]; b != nil {
				if d := c.dests(p.b); len(d) > 0 {
					p.b.Side.Wire.Send(d[0], b, func(error) {})
				}
			}
			return
		}
		if method == "INVITE" && r.StatusCode >= 200 && r.StatusCode < 300 {
			// A target given up answered after all: no one wants it
			// (RFC 3261 §13.2.2.4 — ACK, then BYE).
			c.ackAndBye(cl.Request(), r)
		}
		return
	}
	c.anyResponse = true
	if c.waitT != nil {
		c.waitT.Stop()
	}
	code := r.StatusCode
	if c.tx.Req.Method != "INVITE" {
		if code >= 200 {
			c.client = nil
			if c.sub && code < 300 {
				c.subAnswer(r)
				return
			}
			c.finalNonInvite(r)
		}
		return
	}
	switch {
	case code < 200:
		// RFC 3261 §9.1 — a CANCEL waits for "a provisional response": a 100
		// is one too (§7.2).
		c.heard = true
		if c.cancel {
			c.sendCancel()
			return
		}
		if code == 100 {
			return
		}
		if p := c.pairFor(r); p != nil {
			c.provisional(p, r)
		}
	case code < 300:
		c.client = nil
		c.answer(r)
	default:
		c.client = nil
		c.failure(r)
	}
}

// failure is a non-2xx final response to the B leg's INVITE.
func (c *Call) failure(r *sip.Message) {
	code := r.StatusCode
	t := c.d.Targets[c.next]
	if (code == 401 || code == 407) && t.Auth != nil && !c.authDone && !c.cancel {
		if req := withCredentials(c.sentReq, r, t.Auth, c.bLeg); req != nil {
			c.authDone = true
			if c.send(req, t.Dests[c.dest], t.Wait) {
				return
			}
		}
	}
	if c.cancel || c.final {
		c.finalToA(487, nil)
		return
	}
	if code == 503 || c.d.TryNext != nil && c.d.TryNext(code) {
		c.tried(code)
		c.last = r
		c.next, c.dest, c.authDone = c.next+1, 0, false
		c.try()
		return
	}
	c.tried(code)
	c.relayFinal(r)
}

func (c *Call) finalNonInvite(r *sip.Message) {
	code := r.StatusCode
	t := c.d.Targets[c.next]
	if (code == 401 || code == 407) && t.Auth != nil && !c.authDone {
		if req := withCredentials(c.sentReq, r, t.Auth, c.bLeg); req != nil {
			c.authDone = true
			if c.send(req, t.Dests[c.dest], t.Wait) {
				return
			}
		}
	}
	if code >= 300 && (code == 503 || c.d.TryNext != nil && c.d.TryNext(code)) {
		c.tried(code)
		c.last = r
		c.next, c.dest, c.authDone = c.next+1, 0, false
		c.try()
		return
	}
	c.tried(code)
	c.relayFinal(r)
}

// pairFor returns the early pair of a provisional or 2xx response from the
// B side, making it on its first response (RFC 3261 §12.1.2: each To tag is
// a dialog). A response without a To tag makes none.
func (c *Call) pairFor(r *sip.Message) *pair {
	to, _ := sip.ParseNameAddr(r.Get("To"))
	tag := to.Tag()
	if tag == "" {
		return nil
	}
	for _, p := range c.pairs {
		if p.b.RemoteTag == tag {
			return p
		}
	}
	b := *c.bLeg
	b.RemoteTag, b.target = tag, remote(r)
	rr, _ := r.List("Record-Route")
	b.routeSet = reversed(rr) // RFC 3261 §12.1.2
	var a *Leg
	switch {
	case len(c.pairs) > 0 && c.d.OneDialog:
		a = c.pairs[0].a
	case len(c.pairs) > 0:
		a = c.newALeg(sip.NewTag())
	case c.held != nil:
		a = c.held
	default:
		a = c.newALeg(c.tx.Tag)
	}
	p := &pair{a: a, b: &b}
	c.pairs = append(c.pairs, p)
	c.e.register(c, p)
	return p
}

// newALeg is the A leg's dialog as its INVITE makes it (RFC 3261 §12.1.1).
func (c *Call) newALeg(tag string) *Leg {
	m := c.tx.Req
	from, _ := sip.ParseNameAddr(m.Get("From"))
	n, _, _ := m.CSeq()
	rr, _ := m.List("Record-Route")
	return &Leg{Side: c.aSide, CallID: m.Get("Call-ID"), LocalTag: tag, RemoteTag: from.Tag(),
		LocalURI: withoutTag(m.Get("To")), RemoteURI: withoutTag(m.Get("From")), remoteSeq: n,
		target: remote(m), routeSet: rr, isA: true, reliableOut: map[uint32]rseqMap{}}
}

func reversed(v []string) []string {
	out := slices.Clone(v)
	slices.Reverse(out)
	return out
}

// responseToA builds a response for the A leg's first request from one the
// B side sent.
func (c *Call) responseToA(p *pair, r *sip.Message) *sip.Message {
	tag := c.tx.Tag
	if p != nil {
		tag = p.a.LocalTag
	}
	out := sip.NewResponse(c.tx.Req, r.StatusCode, tag)
	out.Reason = r.Reason
	if p != nil && creating(c.tx.Req.Method) {
		// RFC 3261 §12.1.1 — a response that makes a dialog carries the
		// request's Record-Route and our Contact.
		rr, _ := c.tx.Req.List("Record-Route")
		for _, v := range rr {
			out.Add("Record-Route", v)
		}
		out.Add("Contact", "<"+c.aSide.Contact+">")
	}
	copyHeaders(r, out)
	return out
}

// provisional relays a 1xx with a To tag. One made reliable by the B side
// (RFC 3262) is reliable on the A leg too, with our own RSeq.
func (c *Call) provisional(p *pair, r *sip.Message) {
	out := c.responseToA(p, r)
	rseq, err := atoi(r.Get("RSeq"))
	reliable := err == nil && hasOption(r.Get("Require"), "100rel")
	if reliable {
		// RFC 3262 §4 — a reliable 1xx again (or an older one) is not new.
		if uint32(rseq) <= p.bRSeq && p.bRSeq != 0 {
			return
		}
		p.bRSeq = uint32(rseq)
		if !hasOption(c.tx.Req.Get("Supported"), "100rel") && !hasOption(c.tx.Req.Get("Require"), "100rel") {
			// RFC 3262 §3 — never reliable to a caller that does not support
			// it: it ends here. The role offered 100rel for itself.
			c.prackHere(p.b, r)
			reliable = false
			out.SetList("Require", without(out, "Require", "100rel"))
		}
	}
	if reliable {
		p.a.nextRSeq++
		out.Set("RSeq", itoa(int(p.a.nextRSeq)))
		n, _, _ := r.CSeq()
		p.a.reliableOut[p.a.nextRSeq] = rseqMap{rseq: uint32(rseq), cseq: n, pair: p}
	}
	if c.e.h.Relay(c, r, out, p.a) == Drop && !reliable {
		return
	}
	c.tx.Respond(out)
	if reliable {
		// RFC 3262 §3 — retransmitted until PRACKed, for 64*T1.
		c.reliable[p.a.nextRSeq] = c.retransmit(c.aSide.Timers, func() { c.tx.Respond(out) }, nil)
	}
}

// answer is a 2xx to the B leg's INVITE. The first one wins; a 2xx from
// another fork is acknowledged and ended (RFC 3261 §13.2.2.4).
func (c *Call) answer(r *sip.Message) {
	p := c.pairFor(r)
	if p == nil {
		c.ackAndBye(c.sentReq, r)
		return
	}
	if c.cancel || c.final {
		c.ackAndBye(c.sentReq, r)
		c.finalToA(487, nil)
		return
	}
	// The 2xx's route set and target replace the early ones (§12.1.2,
	// §12.2.1.2).
	p.b.target = remote(r)
	rr, _ := r.List("Record-Route")
	p.b.routeSet = reversed(rr)
	// Not back to the INVITE's CSeq after a PRACK or an UPDATE: the next
	// request must count on (§12.2.1.1).
	n, _, _ := c.sentReq.CSeq()
	p.b.localSeq = max(p.b.localSeq, n)
	c.mu.Lock()
	c.confirmed, c.answered = p, time.Now()
	c.mu.Unlock()
	c.tried(r.StatusCode)
	c.final = true
	for _, rt := range c.reliable {
		rt.stop()
	}
	out := c.responseToA(p, r)
	c.e.h.Relay(c, r, out, p.a)
	c.tx.Respond(out)
	n, _, _ = c.tx.Req.CSeq()
	bn, _, _ := r.CSeq()
	c.waitAck(p.a, n, func() { c.tx.Respond(out) }, p.b, bn, r)
}

// relayFinal passes a non-2xx final response to the A leg and ends the call.
func (c *Call) relayFinal(r *sip.Message) {
	var p *pair
	to, _ := sip.ParseNameAddr(r.Get("To"))
	for _, x := range c.pairs {
		if x.b.RemoteTag == to.Tag() {
			p = x
		}
	}
	out := c.responseToA(nil, r)
	if p != nil {
		out.Set("To", withTag(withoutTag(c.tx.Req.Get("To")), p.a.LocalTag))
	}
	c.e.h.Relay(c, r, out, c.aLeg())
	c.final = true
	c.tx.Respond(out)
	c.end("final response " + itoa(r.StatusCode))
}

// finalToA answers the A leg's request with a response made here.
func (c *Call) finalToA(code int, _ *sip.Message) {
	if !c.final {
		c.final = true
		c.reply(code, nil)
	}
	if c.client == nil {
		c.end("answered " + itoa(code) + " here")
	}
}

// aLeg is the A leg as known before any pair: for Relay of responses.
func (c *Call) aLeg() *Leg {
	if len(c.pairs) > 0 {
		return c.pairs[0].a
	}
	if c.held != nil {
		return c.held
	}
	m := c.tx.Req
	from, _ := sip.ParseNameAddr(m.Get("From"))
	return &Leg{Side: c.aSide, CallID: m.Get("Call-ID"), LocalTag: c.tx.Tag, RemoteTag: from.Tag(),
		LocalURI: withoutTag(m.Get("To")), RemoteURI: withoutTag(m.Get("From")), isA: true}
}

// cancelled: the A leg sent CANCEL. 487 at once; the B leg is cancelled
// when it has sent a provisional (RFC 3261 §9.1), and a 2xx that crosses
// the CANCEL is acknowledged and ended.
func (c *Call) cancelled(by *sip.Message) {
	if c.final {
		return
	}
	c.cancel, c.cancelBy = true, by
	for _, rt := range c.reliable {
		rt.stop()
	}
	c.final = true
	c.reply(487, by)
	if c.client == nil {
		c.end("cancelled")
		return
	}
	if c.heard {
		c.sendCancel()
	}
}

func (c *Call) sendCancel() {
	if c.client == nil || c.cancelSent {
		return
	}
	c.cancelSent = true
	cancel := txn.CancelFor(c.client.Request())
	c.made(c.cancelBy, cancel, c.bLeg)
	_, _ = c.d.Side.Layer.Send(cancel, c.client.Dest(), c.d.Side.Timers, txn.Callbacks{
		Response: func(*sip.Message) {}, Failed: func(error) {}})
	// §9.1 — "If there is no final response for the original request in 64*T1
	// seconds ... the client SHOULD then consider the original transaction
	// cancelled and SHOULD destroy the client transaction". A provisional
	// response does not stop this.
	cl := c.client
	c.cancelT = c.after(64*c.d.Side.Timers.T1, func() {
		if c.client == cl {
			cl.Destroy()
			c.client = nil
			c.giveUp()
		}
	})
}

// ackAndBye acknowledges a 2xx no one wants and ends that dialog.
func (c *Call) ackAndBye(req, r *sip.Message) {
	to, _ := sip.ParseNameAddr(r.Get("To"))
	l := *c.bLeg
	l.RemoteTag, l.target = to.Tag(), remote(r)
	rr, _ := r.List("Record-Route")
	l.routeSet = reversed(rr)
	l.localSeq, _, _ = req.CSeq()
	c.sendAck(&l, l.localSeq, nil)
	c.request(&l, "BYE", nil, nil)
}

// release ends the call from here.
func (c *Call) release(why string) {
	if !c.final {
		c.cancel = true
		c.final = true
		// Local choice: 480 tells the caller nobody can be reached now.
		c.reply(480, nil)
		if c.client == nil || c.tx.Req.Method != "INVITE" {
			c.end(why)
			return
		}
		// The call lasts until the INVITE is over: a 2xx that crosses the
		// CANCEL is still acknowledged and ended (§13.2.2.4), and a CANCEL
		// that has to wait for a provisional response is still sent (§9.1).
		c.why = why
		for _, rt := range c.reliable {
			rt.stop()
		}
		if c.heard {
			c.sendCancel()
		}
		return
	}
	if c.confirmed == nil && c.client != nil {
		return // being ended already
	}
	if p := c.confirmed; p != nil && !c.sub {
		// A subscription dialog has no BYE: it ends with its subscriptions.
		// OPEN: RFC 6665 §4.2.2 — a NOTIFY "terminated" to the subscriber
		// and a SUBSCRIBE Expires 0 to the notifier could end them at once;
		// not sent.
		c.request(p.a, "BYE", nil, nil)
		c.request(p.b, "BYE", nil, nil)
	}
	c.end(why)
}

// without is a header field's values but one.
func without(m *sip.Message, name, tag string) []string {
	list, _ := m.List(name)
	var out []string
	for _, v := range list {
		if !strings.EqualFold(v, tag) {
			out = append(out, v)
		}
	}
	return out
}

func hasOption(v, tag string) bool {
	for _, t := range strings.Split(v, ",") {
		if strings.EqualFold(strings.TrimSpace(t), tag) {
			return true
		}
	}
	return false
}
