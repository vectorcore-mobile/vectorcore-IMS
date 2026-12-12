package proxy

import (
	"sync"
	"time"

	"vectorcore-ims/internal/sip"
	"vectorcore-ims/internal/txn"
)

// respContext is the response context of RFC 3261 §16.7.
type respContext struct {
	p      *Proxy
	tx     *txn.Server
	invite bool

	mu           sync.Mutex
	d            Decision
	msg          *sip.Message // ready except for Via
	next         int          // index of the next hop to try
	client       *txn.Client
	timers       txn.Timers
	provisional  bool // the current hop sent a provisional
	wantCancel   bool
	byCaller     bool // the caller asked for the cancel
	cancelSent   bool
	done         bool
	lastErr      error
	timerC       *time.Timer
	giveUp       *time.Timer
	hopTimer     *time.Timer         // Hop.Timeout of the current hop
	waitTimer    *time.Timer         // Hop.Wait of the current hop
	heard        bool                // the current hop sent a response
	stale        map[int]*txn.Client // INVITE hops given up by Hop.Wait
	staleCancel  map[int]bool        // stale hops already sent a CANCEL
	elsewhere    bool                // a stale hop's 2xx was passed on: the current hop is cancelled
	finalFor     int                 // the hop whose final response was received
	answered     bool                // a 2xx is being passed on
	aborted      bool                // given up by the role
	cancelReason string              // Reason of our CANCEL
	callerReason []string            // Reason header fields of the caller's CANCEL
	held         []*sip.Message      // responses waiting for Hold
	heldFor      []int               // and the hop each belongs to
	holding      bool
}

func (c *respContext) run(m *sip.Message, d Decision) {
	c.mu.Lock()
	c.d = d
	early := c.byCaller || c.tx.CancelledEarly()
	c.mu.Unlock()
	switch {
	case early:
		c.finish(sip.NewResponse(c.tx.Req, 487, c.tx.Tag), true)
	case d.Reject != 0:
		c.finish(sip.NewResponse(c.tx.Req, d.Reject, c.tx.Tag), true)
	case len(d.Hops) == 0:
		c.finish(sip.NewResponse(c.tx.Req, 500, c.tx.Tag), true)
	default:
		prepare(m, d.RecordRoute)
		c.mu.Lock()
		c.msg = m
		c.mu.Unlock()
		if d.Started != nil {
			d.Started(c.abort)
		}
		c.tryNext(nil, false)
	}
}

// abort gives the request up (Decision.Started, Decision.Hold).
func (c *respContext) abort(code int, reason string) {
	c.mu.Lock()
	if c.done || c.answered {
		c.mu.Unlock()
		return
	}
	c.aborted, c.wantCancel, c.cancelReason = true, true, reason
	cl := c.client
	if c.invite && c.provisional {
		c.sendCancel() // RFC 3261 §9.1
	}
	t := c.timers.T1
	c.mu.Unlock()
	c.finish(sip.NewResponse(c.tx.Req, code, c.tx.Tag), true)
	if cl != nil {
		// §9.1 — after 64*T1 without a final response the request is cancelled.
		time.AfterFunc(64*t, cl.Destroy)
	}
}

// tryNext sends to the next hop. With none left it answers with last, or with
// what the last error means.
func (c *respContext) tryNext(last *sip.Message, lastLocal bool) {
	c.mu.Lock()
	if c.done {
		c.mu.Unlock()
		return
	}
	if c.hopTimer != nil {
		c.hopTimer.Stop()
		c.hopTimer = nil
	}
	if c.waitTimer != nil {
		c.waitTimer.Stop()
		c.waitTimer = nil
	}
	for c.next < len(c.d.Hops) && !c.wantCancel {
		hop := c.d.Hops[c.next]
		c.next++
		m := c.msg.Clone()
		if hop.RequestURI != "" {
			m.RequestURI = hop.RequestURI
		}
		if hop.Route != nil {
			m.Del("Route")
			for _, r := range hop.Route {
				m.Add("Route", r)
			}
		}
		if hop.Edit != nil {
			hop.Edit(m)
		}
		// §16.6 item 7 — each try is a new branch.
		via := c.p.layer.Via(hop.Dest, sip.NewBranch())
		m.Prepend("Via", via.String())
		c.provisional, c.timers = false, hop.Timers
		n := c.next
		cl, err := c.p.layer.Send(m, hop.Dest, hop.Timers, txn.Callbacks{
			Response: func(r *sip.Message) { c.response(n, r) },
			Failed:   func(err error) { c.failed(n, err) },
		})
		if err != nil {
			c.lastErr = err
			continue
		}
		c.client = cl
		c.heard = false
		if hop.Wait > 0 {
			waited := hop.Waited
			c.waitTimer = time.AfterFunc(hop.Wait, func() {
				if waited == nil || waited() {
					c.waitExpired(n)
				}
			})
		}
		if c.invite {
			c.resetTimerC()
		}
		if hop.Timeout > 0 {
			c.hopTimer = time.AfterFunc(hop.Timeout, func() { c.hopTimedOut(n) })
		}
		c.mu.Unlock()
		return
	}
	c.client = nil
	cancelled, err := c.byCaller, c.lastErr
	c.mu.Unlock()
	if !cancelled && c.recover(last) {
		return
	}
	switch {
	case cancelled:
		c.finish(sip.NewResponse(c.tx.Req, 487, c.tx.Tag), true)
	case last != nil:
		c.finish(last, lastLocal)
	case c.d.NoAnswer != 0:
		c.finish(sip.NewResponse(c.tx.Req, c.d.NoAnswer, c.tx.Tag), true)
	case err == txn.ErrTimeout:
		// §16.6 item 7. For non-INVITE nothing is sent (RFC 4320 §4.2).
		c.finish(sip.NewResponse(c.tx.Req, 408, c.tx.Tag), true)
	default:
		// §16.9 counts as 503, which §16.7 item 6 turns into 500.
		c.finish(sip.NewResponse(c.tx.Req, 500, c.tx.Tag), true)
	}
}

func (c *respContext) resetTimerC() {
	if c.timerC != nil {
		c.timerC.Stop()
	}
	c.timerC = time.AfterFunc(c.p.cfg.TimerC, c.timerCFired)
}

// timerCFired is RFC 3261 §16.8.
func (c *respContext) timerCFired() {
	c.mu.Lock()
	if c.done || c.client == nil {
		c.mu.Unlock()
		return
	}
	if c.provisional {
		c.wantCancel = true
		c.sendCancel()
		c.mu.Unlock()
		return
	}
	c.client.Destroy()
	c.mu.Unlock()
	c.finish(sip.NewResponse(c.tx.Req, 408, c.tx.Tag), true)
}

// cancelled handles a CANCEL from the caller; reasons are its Reason header
// field values.
func (c *respContext) cancelled(reasons []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.done {
		return
	}
	c.byCaller, c.wantCancel, c.callerReason = true, true, reasons
	// §9.1 — wait for a provisional response first.
	if c.provisional {
		c.sendCancel()
	}
}

// sendCancel is RFC 3261 §9.1. Caller holds mu.
func (c *respContext) sendCancel() {
	if c.cancelSent || c.client == nil {
		return
	}
	c.cancelSent = true
	cl := c.client
	m := txn.CancelFor(cl.Request())
	if c.cancelReason != "" {
		m.Add("Reason", c.cancelReason)
	}
	// RFC 3326 §2 — "Proxies generating a CANCEL request upon reception of a
	// CANCEL from the previous hop that contains a Reason header field SHOULD
	// copy it into the new CANCEL request."
	for _, v := range c.callerReason {
		m.Add("Reason", v)
	}
	_, err := c.p.layer.Send(m, cl.Dest(), c.timers,
		txn.Callbacks{Response: func(*sip.Message) {}, Failed: func(error) {}})
	if err != nil {
		c.p.log.Warn("cancel not sent", "err", err)
	}
	// §9.1 — after 64*T1 without a final response the request is cancelled.
	c.giveUp = time.AfterFunc(64*c.timers.T1, func() {
		c.mu.Lock()
		code := 408
		if c.byCaller {
			code = 487
		}
		done := c.done
		if !done {
			cl.Destroy()
		}
		c.mu.Unlock()
		if !done {
			c.finish(sip.NewResponse(c.tx.Req, code, c.tx.Tag), true)
		}
	})
}

// hopTimedOut is Hop.Timeout: hop n is given up as if it never answered.
// An INVITE hop is kept as with Hop.Wait, so its late responses are handled
// (late); one that sent a provisional gets its CANCEL now (RFC 3261 §9.1).
func (c *respContext) hopTimedOut(n int) {
	c.mu.Lock()
	if n != c.next || c.done || c.finalFor == n || c.client == nil || c.wantCancel {
		c.mu.Unlock()
		return
	}
	if c.invite {
		if c.stale == nil {
			c.stale = map[int]*txn.Client{}
		}
		c.stale[n] = c.client
		if c.provisional {
			if c.staleCancel == nil {
				c.staleCancel = map[int]bool{}
			}
			c.staleCancel[n] = true
			c.cancelClient(c.client)
		}
	} else {
		c.client.Destroy()
	}
	c.lastErr = txn.ErrTimeout
	c.mu.Unlock()
	c.tryNext(nil, false)
}

// waitExpired is Hop.Wait: hop n sent no response in time.
func (c *respContext) waitExpired(n int) {
	c.mu.Lock()
	if n != c.next || c.done || c.heard || c.finalFor == n || c.client == nil {
		c.mu.Unlock()
		return
	}
	if c.invite {
		if c.stale == nil {
			c.stale = map[int]*txn.Client{}
		}
		c.stale[n] = c.client // kept: a late provisional gets a CANCEL
	} else {
		c.client.Destroy()
	}
	c.lastErr = txn.ErrTimeout
	c.mu.Unlock()
	c.tryNext(nil, false)
}

// late handles a response from an INVITE hop given up by Hop.Wait. Caller
// holds mu; it is released.
func (c *respContext) late(n int, r *sip.Message) {
	cl := c.stale[n]
	if cl == nil {
		c.mu.Unlock()
		return
	}
	switch code := r.StatusCode; {
	case code < 200:
		// RFC 3261 §9.1 — the CANCEL waits for a provisional; one is enough.
		// The hop stays in stale until its final response: a 2xx may cross
		// the CANCEL (§9.1, §15) and must still reach Abandoned.
		if !c.staleCancel[n] {
			if c.staleCancel == nil {
				c.staleCancel = map[int]bool{}
			}
			c.staleCancel[n] = true
			c.cancelClient(cl)
		}
		c.mu.Unlock()
	case code < 300:
		out := r.Clone()
		out.SetTopVia(nil)
		if abandoned := c.d.Abandoned; abandoned != nil {
			c.mu.Unlock()
			abandoned(out)
			return
		}
		// RFC 3261 §16.7 step 5 — every 2xx to an INVITE is forwarded, also
		// after a final response. Step 10 — once a final response is
		// forwarded, the pending hop gets a CANCEL: now if it sent a
		// provisional, otherwise when it does (§9.1).
		if !c.done {
			c.elsewhere, c.wantCancel = true, true
			if c.provisional {
				c.sendCancel()
			}
		}
		c.mu.Unlock()
		c.finish2xx(out)
	default:
		delete(c.stale, n)
		delete(c.staleCancel, n)
		c.mu.Unlock()
	}
}

// cancelClient sends a CANCEL for a client transaction (RFC 3261 §9.1).
// Caller holds mu.
func (c *respContext) cancelClient(cl *txn.Client) {
	m := txn.CancelFor(cl.Request())
	if _, err := c.p.layer.Send(m, cl.Dest(), c.timers,
		txn.Callbacks{Response: func(*sip.Message) {}, Failed: func(error) {}}); err != nil {
		c.p.log.Warn("cancel not sent", "err", err)
	}
}

// recover asks Decision.Recover; true when the request goes on.
func (c *respContext) recover(last *sip.Message) bool {
	c.mu.Lock()
	rec, heard := c.d.Recover, c.heard
	stop := c.done || c.wantCancel || c.aborted
	c.mu.Unlock()
	if rec == nil || stop {
		return false
	}
	m, d, ok := rec(last, heard)
	if !ok {
		return false
	}
	c.mu.Lock()
	// New hops go after the old ones, so that a late response from an old
	// hop cannot pass for one of the new.
	old := c.d.Hops
	c.next = len(old)
	d.Hops = append(old[:len(old):len(old)], d.Hops...)
	c.d, c.lastErr = d, nil
	c.mu.Unlock()
	if d.Reject != 0 {
		c.finish(sip.NewResponse(c.tx.Req, d.Reject, c.tx.Tag), true)
		return true
	}
	prepare(m, d.RecordRoute)
	c.mu.Lock()
	c.msg = m
	c.mu.Unlock()
	c.tryNext(nil, false)
	return true
}

func (c *respContext) failed(n int, err error) {
	c.mu.Lock()
	if n != c.next {
		c.mu.Unlock()
		return
	}
	c.lastErr = err
	c.mu.Unlock()
	c.tryNext(nil, false)
}

// response passes a response on, after Decision.Hold has seen it.
func (c *respContext) response(n int, r *sip.Message) {
	c.mu.Lock()
	if n == c.next {
		c.heard = c.heard || r.StatusCode < 200
		if r.StatusCode >= 200 {
			c.finalFor = n // a Hop.Wait that fires now must not give the hop up
		}
		if c.waitTimer != nil {
			c.waitTimer.Stop()
			c.waitTimer = nil
		}
	}
	if c.d.Hold == nil {
		c.mu.Unlock()
		c.handle(n, r)
		return
	}
	if r.StatusCode > 100 && r.StatusCode < 200 {
		c.provisional = true
	}
	if r.StatusCode >= 200 && n == c.next {
		c.finalFor = n
	}
	c.held, c.heldFor = append(c.held, r), append(c.heldFor, n)
	start := !c.holding
	c.holding = true
	c.mu.Unlock()
	if start {
		go c.drain()
	}
}

func (c *respContext) drain() {
	for {
		c.mu.Lock()
		if len(c.held) == 0 {
			c.holding = false
			c.mu.Unlock()
			return
		}
		r, n := c.held[0], c.heldFor[0]
		c.held, c.heldFor = c.held[1:], c.heldFor[1:]
		ask := n == c.next && c.stale[n] == nil && !c.aborted && r.StatusCode > 100 && r.StatusCode < 300
		c.mu.Unlock()
		if ask {
			if code := c.d.Hold(r); code != 0 {
				if r.StatusCode >= 200 {
					c.mu.Lock()
					c.cancelSent = true // too late to cancel
					c.mu.Unlock()
				}
				c.abort(code, "")
			}
		}
		c.handle(n, r)
	}
}

// handle is RFC 3261 §16.7.
func (c *respContext) handle(n int, r *sip.Message) {
	code := r.StatusCode
	c.mu.Lock()
	// A hop given up is stale even when no other hop came after it.
	if n != c.next || c.stale[n] != nil {
		c.late(n, r)
		return
	}
	if code < 200 {
		c.provisional = true
		if c.invite && code > 100 && !c.done {
			c.resetTimerC() // item 2
		}
		if c.wantCancel && (!c.done || c.aborted || c.elsewhere) {
			c.sendCancel()
		}
		forward := code > 100 && !c.done
		onResponse := c.d.OnResponse
		c.mu.Unlock()
		if forward {
			c.forward(onResponse, r)
		}
		return
	}
	c.finalFor = n
	c.mu.Unlock()
	if code == 503 {
		// RFC 3263 §4.3 — 503 means: try the next address.
		// RFC 3261 §16.7 item 6 — it is not passed on.
		c.tryNext(sip.NewResponse(c.tx.Req, 500, c.tx.Tag), true)
		return
	}
	// Item 3.
	out := r.Clone()
	out.SetTopVia(nil)
	if c.d.TryNext != nil && code >= 300 && c.d.TryNext(code) {
		c.tryNext(out, false)
		return
	}
	if code < 300 {
		// Every 2xx to an INVITE is forwarded, also after the first.
		c.finish2xx(out)
		return
	}
	if c.recover(out) {
		return
	}
	c.finish(out, false)
}

func (c *respContext) forward(onResponse func(*sip.Message, bool), r *sip.Message) {
	out := r.Clone()
	out.SetTopVia(nil)
	if onResponse != nil {
		onResponse(out, false)
	}
	c.tx.Respond(out)
}

func (c *respContext) finish2xx(out *sip.Message) {
	c.mu.Lock()
	onResponse := c.d.OnResponse
	first := !c.done
	if c.aborted {
		abandoned := c.d.Abandoned
		c.mu.Unlock()
		if c.invite && abandoned != nil {
			abandoned(out)
		}
		return
	}
	c.answered = true
	c.mu.Unlock()
	if !first && !c.invite {
		return
	}
	if onResponse != nil {
		onResponse(out, false)
	}
	if !c.tx.Respond(out) && c.invite {
		// A final response that was not a 2xx went first (a hop given up
		// by Hop.Wait answered late): RFC 3261 §16.7 step 5.
		c.tx.ForwardLate(out)
	}
	if first {
		c.end()
	}
}

// finish sends a final response that is not a 2xx and ends the context.
func (c *respContext) finish(out *sip.Message, local bool) {
	c.mu.Lock()
	done, onResponse := c.done, c.d.OnResponse
	c.mu.Unlock()
	if done {
		return
	}
	if onResponse != nil {
		onResponse(out, local)
	}
	if !c.tx.Respond(out) {
		// Nothing may be sent (RFC 4320); the transaction must still end.
		c.tx.Terminate()
	}
	c.end()
}

// end runs the cleanup once, however the request finished.
func (c *respContext) end() {
	c.mu.Lock()
	if c.done {
		c.mu.Unlock()
		return
	}
	c.done = true
	for _, t := range []*time.Timer{c.timerC, c.giveUp, c.hopTimer, c.waitTimer} {
		if t != nil {
			t.Stop()
		}
	}
	onDone := c.d.OnDone
	c.mu.Unlock()
	c.p.mu.Lock()
	delete(c.p.contexts, c.tx)
	c.p.mu.Unlock()
	if onDone != nil {
		onDone()
	}
}
