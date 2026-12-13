package proxy

import (
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"vectorcore-ims/internal/sip"
	"vectorcore-ims/internal/txn"
)

// respContext is the response context of RFC 3261 §16.7. It holds one branch
// per target of the current wave (§16.6: targets of one wave are tried in
// parallel, the waves in turn).
type respContext struct {
	p      *Proxy
	tx     *txn.Server
	invite bool

	mu           sync.Mutex
	d            Decision
	msg          *sip.Message // ready except for Via
	waves        [][]Target
	wave         int       // index of the current wave
	branches     []*branch // of the current wave
	outcomes     []outcome // of the branches of the current decision that ended
	starting     bool      // branches of a wave are being started
	breadth      int       // incoming Max-Breadth (RFC 5393), 0 when not applied
	wantCancel   bool      // no more hops, branches or waves (RFC 3261 §16.7 steps 5, 10; §16.10)
	byCaller     bool      // the caller asked for the cancel
	done         bool
	answered     bool     // a 2xx is being passed on
	aborted      bool     // given up by the role
	callerReason []string // Reason header fields of the caller's CANCEL
	held         []heldResponse
	holding      bool
	seen199      map[string]bool // early dialogs (To tags) a 199 was sent for
}

// outcome is how a branch ended: with a final response (local: made here),
// or with an error and no response.
type outcome struct {
	r     *sip.Message
	local bool
	err   error
	heard bool // its last hop sent a provisional response
}

type heldResponse struct {
	b *branch
	n int
	r *sip.Message
}

// early199 is an early dialog that a final response ended (RFC 6228 §6).
type early199 struct {
	tag    string
	reason string // Reason header field value
}

// branch is one target: its hops are tried in turn.
type branch struct {
	c           *respContext
	hops        []Hop
	breadth     int // Max-Breadth of its requests, 0 when not applied
	next        int // number of hops tried; the current hop is next
	client      *txn.Client
	timers      txn.Timers
	provisional bool // the current hop sent a provisional
	heard       bool // the current hop sent a response
	wantCancel  bool
	cancelSent  bool
	why         []string // Reason header fields of its CANCEL
	over        bool     // ended: final response, error or no hop left
	finalFor    int      // the hop whose final response was received
	lastErr     error
	timerC      *time.Timer
	giveUp      *time.Timer
	hopTimer    *time.Timer         // Hop.Timeout of the current hop
	waitTimer   *time.Timer         // Hop.Wait of the current hop
	stale       map[int]*txn.Client // INVITE hops given up by Hop.Wait or Hop.Timeout
	staleCancel map[int]bool        // stale hops already sent a CANCEL
	early       map[int][]string    // To tags of early dialogs, by hop
	pending199  []early199          // ended early dialogs, sent if the response is held
}

// TS 24.229 §5.4.3.3 (last paragraphs), RFC 3326 — the Reason of the CANCELs
// sent when another branch answered.
const completedElsewhere = `SIP;cause=200;text="Call completed elsewhere"`

// causeOf is an RFC 3326 Reason header field value for a status code.
func causeOf(r *sip.Message) string {
	text := sip.ReasonPhrase(r.StatusCode)
	if text == "" {
		text = r.Reason
	}
	v := "SIP;cause=" + strconv.Itoa(r.StatusCode)
	if text != "" {
		v += `;text="` + strings.ReplaceAll(text, `"`, "") + `"`
	}
	return v
}

// waves groups the targets of d by Wave. Decision.Hops is one wave with one
// target.
func waves(d Decision) [][]Target {
	if len(d.Targets) == 0 {
		if len(d.Hops) == 0 {
			return nil
		}
		return [][]Target{{{Hops: d.Hops}}}
	}
	t := slices.Clone(d.Targets)
	slices.SortStableFunc(t, func(a, b Target) int { return a.Wave - b.Wave })
	var out [][]Target
	for i, x := range t {
		if i == 0 || x.Wave != t[i-1].Wave {
			out = append(out, nil)
		}
		out[len(out)-1] = append(out[len(out)-1], x)
	}
	return out
}

func (c *respContext) run(m *sip.Message, d Decision) {
	c.mu.Lock()
	c.d = d
	c.waves = waves(d)
	early := c.byCaller || c.tx.CancelledEarly()
	c.mu.Unlock()
	switch {
	case early:
		c.finish(sip.NewResponse(c.tx.Req, 487, c.tx.Tag), true)
	case d.Reject != 0:
		c.finish(sip.NewResponse(c.tx.Req, d.Reject, c.tx.Tag), true)
	case len(c.waves) == 0:
		c.finish(sip.NewResponse(c.tx.Req, 500, c.tx.Tag), true)
	default:
		prepare(m, d.RecordRoute)
		c.breadth = c.p.maxBreadth(m)
		c.mu.Lock()
		c.msg = m
		c.mu.Unlock()
		if d.Started != nil {
			d.Started(c.abort)
		}
		c.startWave()
	}
}

// maxBreadth is RFC 5393 §5.3.3 for a received request: it returns the
// Incoming Max-Breadth and leaves one Max-Breadth in m. 0 when not applied.
func (p *Proxy) maxBreadth(m *sip.Message) int {
	limit := p.cfg.MaxBreadth
	if limit == 0 {
		return 0
	}
	v, err := strconv.Atoi(strings.TrimSpace(m.Get("Max-Breadth")))
	// "If a SIP proxy receives a request with no Max-Breadth header field
	// value, it MUST add one" and "If this maximum is exceeded ... MUST
	// overwrite it". OPEN: RFC 5393 names nothing for a value that is not a
	// positive integer, or for several; it is overwritten as if missing.
	if err != nil || v < 1 || v > limit || m.Count("Max-Breadth") != 1 {
		v = limit
	}
	m.Set("Max-Breadth", strconv.Itoa(v))
	return v
}

// startWave starts a branch for each target of the current wave.
func (c *respContext) startWave() {
	c.mu.Lock()
	if c.done {
		c.mu.Unlock()
		return
	}
	targets := c.waves[c.wave]
	k := len(targets)
	if c.breadth > 0 && k > c.breadth {
		// RFC 5393 §5.3.3 — not enough Max-Breadth for the parallel fork.
		c.mu.Unlock()
		c.finish(sip.NewResponse(c.tx.Req, 440, c.tx.Tag), true)
		return
	}
	c.branches = nil
	for i, t := range targets {
		b := &branch{c: c, hops: t.Hops}
		if c.breadth > 0 {
			// RFC 5393 §5.3.3 — Outgoing Max-Breadth may not exceed the
			// Incoming; the branches of a wave share it.
			b.breadth = c.breadth / k
			if i < c.breadth%k {
				b.breadth++
			}
		}
		c.branches = append(c.branches, b)
	}
	list := slices.Clone(c.branches)
	c.starting = true
	c.mu.Unlock()
	for _, b := range list {
		b.tryNext(nil, false)
	}
	c.mu.Lock()
	c.starting = false
	all := c.allOver()
	c.mu.Unlock()
	if all {
		c.conclude()
	}
}

// allOver reports whether every branch of the current wave ended. Caller
// holds mu.
func (c *respContext) allOver() bool {
	for _, b := range c.branches {
		if !b.over {
			return false
		}
	}
	return true
}

// live returns the branches of the current wave that have not ended. Caller
// holds mu.
func (c *respContext) live() []*branch {
	var out []*branch
	for _, b := range c.branches {
		if !b.over {
			out = append(out, b)
		}
	}
	return out
}

// abort gives the request up (Decision.Started, Decision.Hold).
func (c *respContext) abort(code int, reason string) {
	c.mu.Lock()
	if c.done || c.answered {
		c.mu.Unlock()
		return
	}
	c.aborted, c.wantCancel = true, true
	var why []string
	if reason != "" {
		why = []string{reason}
	}
	type pending struct {
		cl *txn.Client
		t  time.Duration
	}
	var clients []pending
	for _, b := range c.live() {
		b.cancel(why)
		if b.client != nil {
			clients = append(clients, pending{b.client, b.timers.T1})
		}
	}
	c.mu.Unlock()
	c.finish(sip.NewResponse(c.tx.Req, code, c.tx.Tag), true)
	for _, p := range clients {
		// §9.1 — after 64*T1 without a final response the request is cancelled.
		time.AfterFunc(64*p.t, p.cl.Destroy)
	}
}

// cancelled handles a CANCEL from the caller (RFC 3261 §16.10); reasons are
// its Reason header field values.
func (c *respContext) cancelled(reasons []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.done {
		return
	}
	c.byCaller, c.wantCancel, c.callerReason = true, true, reasons
	// RFC 3326 §2 — "Proxies generating a CANCEL request upon reception of a
	// CANCEL from the previous hop that contains a Reason header field SHOULD
	// copy it into the new CANCEL request."
	for _, b := range c.live() {
		b.cancel(reasons)
	}
}

// cancelOthers cancels every live branch but b (RFC 3261 §16.7 steps 5 and
// 10), with the Reason why. Caller holds mu.
func (c *respContext) cancelOthers(b *branch, why string) {
	c.wantCancel = true
	for _, o := range c.live() {
		if o != b {
			o.cancel([]string{why})
		}
	}
}

// tryNext sends to the branch's next hop. With none left the branch ends with
// last, or with its last error.
func (b *branch) tryNext(last *sip.Message, lastLocal bool) {
	c := b.c
	c.mu.Lock()
	if b.over {
		c.mu.Unlock()
		return
	}
	if c.done {
		b.over = true
		c.mu.Unlock()
		return
	}
	b.stopHopTimers()
	for b.next < len(b.hops) && !b.wantCancel && !c.wantCancel {
		hop := b.hops[b.next]
		b.next++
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
		if b.breadth > 0 {
			m.Set("Max-Breadth", strconv.Itoa(b.breadth)) // RFC 5393 §5.3.3
		}
		if hop.Edit != nil {
			hop.Edit(m)
		}
		// §16.6 item 7 — each try is a new branch.
		via := c.p.layer.Via(hop.Dest, sip.NewBranch())
		m.Prepend("Via", via.String())
		b.provisional, b.timers = false, hop.Timers
		n := b.next
		cl, err := c.p.layer.Send(m, hop.Dest, hop.Timers, txn.Callbacks{
			Response: func(r *sip.Message) { c.response(b, n, r) },
			Failed:   func(err error) { b.failed(n, err) },
		})
		if err != nil {
			b.lastErr = err
			continue
		}
		b.client = cl
		b.heard = false
		if hop.Wait > 0 {
			waited := hop.Waited
			b.waitTimer = time.AfterFunc(hop.Wait, func() {
				if waited == nil || waited() {
					b.waitExpired(n)
				}
			})
		}
		if c.invite {
			b.resetTimerC()
		}
		if hop.Timeout > 0 {
			b.hopTimer = time.AfterFunc(hop.Timeout, func() { b.hopTimedOut(n) })
		}
		// RFC 6228 §6 — the response that ended the early dialogs of the
		// hop before is not passed on.
		p := b.pending199
		b.pending199 = nil
		c.mu.Unlock()
		c.send199(p)
		return
	}
	b.client = nil
	o := outcome{r: last, local: lastLocal, err: b.lastErr, heard: b.heard}
	c.mu.Unlock()
	b.end(o)
}

// end ends the branch. When it was the last of its wave, the next wave
// starts or the request is answered.
func (b *branch) end(o outcome) {
	c := b.c
	c.mu.Lock()
	if b.over {
		c.mu.Unlock()
		return
	}
	b.over = true
	b.stopHopTimers()
	for _, t := range []*time.Timer{b.timerC, b.giveUp} {
		if t != nil {
			t.Stop()
		}
	}
	c.outcomes = append(c.outcomes, o)
	p := b.pending199
	b.pending199 = nil
	last := !c.starting && c.allOver()
	nextWave := last && !c.wantCancel && !c.done && c.wave+1 < len(c.waves)
	c.mu.Unlock()
	if !last || nextWave {
		// RFC 6228 §6 — the final response is held: other branches or waves
		// may still answer.
		c.send199(p)
	}
	if !last {
		return
	}
	if nextWave {
		c.mu.Lock()
		c.wave++
		c.mu.Unlock()
		c.startWave()
		return
	}
	c.conclude()
}

// conclude answers the request once every branch has ended (RFC 3261 §16.7
// step 6), unless Decision.Recover goes on.
func (c *respContext) conclude() {
	c.mu.Lock()
	if c.done {
		c.mu.Unlock()
		return
	}
	cancelled := c.byCaller
	best := c.best()
	timeout := false
	for _, o := range c.outcomes {
		timeout = timeout || o.err == txn.ErrTimeout
	}
	c.mu.Unlock()
	var last *sip.Message
	if best != nil {
		last = best.r
	}
	c.mu.Lock()
	rec := c.d.Recover != nil
	c.mu.Unlock()
	if !cancelled && rec {
		// Recover may block (a Diameter query, say): not on the goroutine
		// that delivered the last response or error.
		go func() {
			if !c.recover(last) {
				c.fail(best, timeout)
			}
		}()
		return
	}
	c.fail(best, timeout)
}

// fail answers the request after every branch failed (RFC 3261 §16.7 step 6):
// with best, the best response received or made here, if there is one.
func (c *respContext) fail(best *outcome, timeout bool) {
	c.mu.Lock()
	cancelled := c.byCaller
	c.mu.Unlock()
	switch {
	case cancelled:
		c.finish(sip.NewResponse(c.tx.Req, 487, c.tx.Tag), true)
	case best != nil:
		c.finish(best.r, best.local)
	case c.d.NoAnswer != 0:
		c.finish(sip.NewResponse(c.tx.Req, c.d.NoAnswer, c.tx.Tag), true)
	case timeout:
		// §16.6 item 7. For non-INVITE nothing is sent (RFC 4320 §4.2).
		c.finish(sip.NewResponse(c.tx.Req, 408, c.tx.Tag), true)
	default:
		// §16.9 counts as 503, which §16.7 item 6 turns into 500.
		c.finish(sip.NewResponse(c.tx.Req, 500, c.tx.Tag), true)
	}
}

// best is RFC 3261 §16.7 steps 6 and 7: a 6xx if any, else the lowest class;
// in the 4xx class responses that affect resubmission first; a received
// response before one made here; else the first. A 401 or 407 gets the
// challenges of the others. Caller holds mu. nil when no branch had a
// response.
func (c *respContext) best() *outcome {
	resubmit := func(code int) bool {
		return code == 401 || code == 407 || code == 415 || code == 420 || code == 484
	}
	better := func(a, b *outcome) bool {
		ca, cb := a.r.StatusCode, b.r.StatusCode
		if (ca >= 600) != (cb >= 600) {
			return ca >= 600
		}
		if ca/100 != cb/100 {
			return ca/100 < cb/100
		}
		if ca/100 == 4 && resubmit(ca) != resubmit(cb) {
			return resubmit(ca)
		}
		return !a.local && b.local
	}
	var best *outcome
	for i := range c.outcomes {
		o := &c.outcomes[i]
		if o.r != nil && (best == nil || better(o, best)) {
			best = o
		}
	}
	if best == nil {
		return nil
	}
	out := *best
	if code := out.r.StatusCode; code == 401 || code == 407 {
		out.r = out.r.Clone()
		for i := range c.outcomes {
			o := &c.outcomes[i]
			if o == best || o.r == nil || o.r.StatusCode != 401 && o.r.StatusCode != 407 {
				continue
			}
			for _, h := range o.r.Headers {
				if strings.EqualFold(h.Name, "WWW-Authenticate") || strings.EqualFold(h.Name, "Proxy-Authenticate") {
					out.r.Add(h.Name, h.Value)
				}
			}
		}
	}
	return &out
}

func (b *branch) stopHopTimers() {
	if b.hopTimer != nil {
		b.hopTimer.Stop()
		b.hopTimer = nil
	}
	if b.waitTimer != nil {
		b.waitTimer.Stop()
		b.waitTimer = nil
	}
}

// resetTimerC is RFC 3261 §16.8: one timer per client transaction. Caller
// holds mu.
func (b *branch) resetTimerC() {
	if b.timerC != nil {
		b.timerC.Stop()
	}
	b.timerC = time.AfterFunc(b.c.p.cfg.TimerC, b.timerCFired)
}

// timerCFired is RFC 3261 §16.8.
func (b *branch) timerCFired() {
	c := b.c
	c.mu.Lock()
	if c.done || b.over || b.client == nil {
		c.mu.Unlock()
		return
	}
	if b.provisional {
		b.wantCancel = true
		b.sendCancel()
		c.mu.Unlock()
		return
	}
	b.client.Destroy()
	b.client = nil
	c.mu.Unlock()
	b.end(outcome{r: sip.NewResponse(c.tx.Req, 408, c.tx.Tag), local: true})
}

// cancel asks for a CANCEL of the current hop, sent now if it sent a
// provisional and otherwise when it does (RFC 3261 §9.1). Caller holds mu.
func (b *branch) cancel(why []string) {
	if b.over || b.wantCancel {
		return
	}
	b.wantCancel, b.why = true, why
	if b.provisional {
		b.sendCancel()
	}
}

// sendCancel is RFC 3261 §9.1. Caller holds mu.
func (b *branch) sendCancel() {
	c := b.c
	if b.cancelSent || b.client == nil || !c.invite {
		return
	}
	b.cancelSent = true
	cl := b.client
	m := txn.CancelFor(cl.Request())
	for _, v := range b.why {
		m.Add("Reason", v)
	}
	_, err := c.p.layer.Send(m, cl.Dest(), b.timers,
		txn.Callbacks{Response: func(*sip.Message) {}, Failed: func(error) {}})
	if err != nil {
		c.p.log.Warn("cancel not sent", "err", err)
	}
	// §9.1 — after 64*T1 without a final response the request is cancelled.
	b.giveUp = time.AfterFunc(64*b.timers.T1, func() {
		c.mu.Lock()
		code := 408
		if c.byCaller {
			code = 487
		}
		over := b.over || b.client != cl
		if !over {
			cl.Destroy()
		}
		c.mu.Unlock()
		if !over {
			b.end(outcome{r: sip.NewResponse(c.tx.Req, code, c.tx.Tag), local: true})
		}
	})
}

// hopTimedOut is Hop.Timeout: hop n is given up as if it never answered.
// An INVITE hop is kept as with Hop.Wait, so its late responses are handled
// (late); one that sent a provisional gets its CANCEL now (RFC 3261 §9.1).
func (b *branch) hopTimedOut(n int) {
	c := b.c
	c.mu.Lock()
	if n != b.next || c.done || b.over || b.finalFor == n || b.client == nil || b.wantCancel {
		c.mu.Unlock()
		return
	}
	if c.invite {
		if b.stale == nil {
			b.stale = map[int]*txn.Client{}
		}
		b.stale[n] = b.client
		if b.provisional {
			if b.staleCancel == nil {
				b.staleCancel = map[int]bool{}
			}
			b.staleCancel[n] = true
			c.cancelClient(b.client, b.timers)
		}
	} else {
		b.client.Destroy()
	}
	b.lastErr = txn.ErrTimeout
	c.mu.Unlock()
	b.tryNext(nil, false)
}

// waitExpired is Hop.Wait: hop n sent no response in time.
func (b *branch) waitExpired(n int) {
	c := b.c
	c.mu.Lock()
	if n != b.next || c.done || b.over || b.heard || b.finalFor == n || b.client == nil {
		c.mu.Unlock()
		return
	}
	if c.invite {
		if b.stale == nil {
			b.stale = map[int]*txn.Client{}
		}
		b.stale[n] = b.client // kept: a late provisional gets a CANCEL
	} else {
		b.client.Destroy()
	}
	b.lastErr = txn.ErrTimeout
	c.mu.Unlock()
	b.tryNext(nil, false)
}

// late handles a response from an INVITE hop given up by Hop.Wait or
// Hop.Timeout. Caller holds mu; it is released.
func (b *branch) late(n int, r *sip.Message) {
	c := b.c
	cl := b.stale[n]
	if cl == nil {
		c.mu.Unlock()
		return
	}
	switch code := r.StatusCode; {
	case code < 200:
		// RFC 3261 §9.1 — the CANCEL waits for a provisional; one is enough.
		// The hop stays in stale until its final response: a 2xx may cross
		// the CANCEL (§9.1, §15) and must still reach Abandoned.
		if !b.staleCancel[n] {
			if b.staleCancel == nil {
				b.staleCancel = map[int]bool{}
			}
			b.staleCancel[n] = true
			c.cancelClient(cl, b.timers)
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
		// forwarded, the pending hops get a CANCEL: now if they sent a
		// provisional, otherwise when they do (§9.1).
		if !c.done {
			c.cancelOthers(nil, completedElsewhere)
		}
		c.mu.Unlock()
		c.finish2xx(out)
	default:
		delete(b.stale, n)
		delete(b.staleCancel, n)
		p := b.ended(n, r)
		c.mu.Unlock()
		c.send199(p)
	}
}

// cancelClient sends a CANCEL for a client transaction (RFC 3261 §9.1).
// Caller holds mu.
func (c *respContext) cancelClient(cl *txn.Client, t txn.Timers) {
	m := txn.CancelFor(cl.Request())
	if _, err := c.p.layer.Send(m, cl.Dest(), t,
		txn.Callbacks{Response: func(*sip.Message) {}, Failed: func(error) {}}); err != nil {
		c.p.log.Warn("cancel not sent", "err", err)
	}
}

// recover asks Decision.Recover; true when the request goes on.
func (c *respContext) recover(last *sip.Message) bool {
	c.mu.Lock()
	rec := c.d.Recover
	heard := false
	for _, o := range c.outcomes {
		heard = heard || o.heard
	}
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
	if c.done || c.wantCancel || c.aborted {
		// Given up while Recover ran: a CANCEL from the caller gets its 487
		// (fail); after abort the answer is already sent.
		c.mu.Unlock()
		return false
	}
	c.d, c.waves, c.wave, c.branches, c.outcomes = d, waves(d), 0, nil, nil
	c.mu.Unlock()
	if d.Reject != 0 {
		c.finish(sip.NewResponse(c.tx.Req, d.Reject, c.tx.Tag), true)
		return true
	}
	if len(c.waves) == 0 {
		c.finish(sip.NewResponse(c.tx.Req, 500, c.tx.Tag), true)
		return true
	}
	prepare(m, d.RecordRoute)
	if c.breadth > 0 {
		m.Set("Max-Breadth", strconv.Itoa(c.breadth))
	}
	c.mu.Lock()
	c.msg = m
	c.mu.Unlock()
	c.startWave()
	return true
}

func (b *branch) failed(n int, err error) {
	c := b.c
	c.mu.Lock()
	if n != b.next || b.over {
		c.mu.Unlock()
		return
	}
	b.lastErr = err
	c.mu.Unlock()
	b.tryNext(nil, false)
}

// response passes a response on, after Decision.Hold has seen it.
func (c *respContext) response(b *branch, n int, r *sip.Message) {
	c.mu.Lock()
	if n == b.next {
		b.heard = b.heard || r.StatusCode < 200
		if r.StatusCode >= 200 {
			b.finalFor = n // a Hop.Wait that fires now must not give the hop up
		}
		if b.waitTimer != nil {
			b.waitTimer.Stop()
			b.waitTimer = nil
		}
	}
	if c.d.Hold == nil {
		c.mu.Unlock()
		c.handle(b, n, r)
		return
	}
	if r.StatusCode > 100 && r.StatusCode < 200 {
		b.provisional = true
	}
	c.held = append(c.held, heldResponse{b, n, r})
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
		h := c.held[0]
		c.held = c.held[1:]
		ask := h.n == h.b.next && h.b.stale[h.n] == nil && !c.aborted && h.r.StatusCode > 100 && h.r.StatusCode < 300
		c.mu.Unlock()
		if ask {
			if code := c.d.Hold(h.r); code != 0 {
				if h.r.StatusCode >= 200 {
					c.mu.Lock()
					h.b.cancelSent = true // too late to cancel
					c.mu.Unlock()
				}
				c.abort(code, "")
			}
		}
		c.handle(h.b, h.n, h.r)
	}
}

// handle is RFC 3261 §16.7 for a response of hop n of branch b.
func (c *respContext) handle(b *branch, n int, r *sip.Message) {
	code := r.StatusCode
	c.mu.Lock()
	// A hop given up is stale even when no other hop came after it.
	if n != b.next || b.stale[n] != nil {
		b.late(n, r)
		return
	}
	if code < 200 {
		b.provisional = true
		if c.invite && code > 100 && !b.over {
			b.resetTimerC() // item 2
		}
		if b.wantCancel {
			b.sendCancel()
		}
		forward := code > 100 && !c.done
		if forward && c.invite {
			b.noteEarly(n, r)
		}
		onResponse := c.d.OnResponse
		c.mu.Unlock()
		if forward {
			c.forward(onResponse, r)
		}
		return
	}
	b.finalFor = n
	if b.timerC != nil {
		b.timerC.Stop()
	}
	if code >= 300 {
		b.pending199 = append(b.pending199, b.ended(n, r)...)
	}
	c.mu.Unlock()
	if code == 503 {
		// RFC 3263 §4.3 — 503 means: try the next address.
		// RFC 3261 §16.7 item 6 — it is not passed on.
		b.tryNext(sip.NewResponse(c.tx.Req, 500, c.tx.Tag), true)
		return
	}
	// Item 3.
	out := r.Clone()
	out.SetTopVia(nil)
	if c.d.TryNext != nil && code >= 300 && c.d.TryNext(code) {
		b.tryNext(out, false)
		return
	}
	if code < 300 {
		c.mu.Lock()
		b.over = true // its other hops are not tried
		b.stopHopTimers()
		if c.invite {
			// Step 10 — the other branches are cancelled.
			c.cancelOthers(b, completedElsewhere)
		} else {
			// TS 24.229 §5.4.3.3 NOTE 29 — only the first 2xx is returned
			// (step 5: exactly one final response to a non-INVITE).
			c.wantCancel = true
		}
		c.mu.Unlock()
		c.finish2xx(out)
		return
	}
	if code >= 600 {
		// Step 5 — a 6xx: the others get a CANCEL, no new branches;
		// TS 24.229 §5.4.3.3 — with the 6xx as the Reason.
		c.mu.Lock()
		c.cancelOthers(b, causeOf(out))
		c.mu.Unlock()
	}
	b.end(outcome{r: out, heard: b.heard})
}

// noteEarly keeps the To tag of a provisional response that creates an
// early dialog (RFC 6228 §6), and notes a 199 passed on. Caller holds mu.
func (b *branch) noteEarly(n int, r *sip.Message) {
	to, err := sip.ParseNameAddr(r.Get("To"))
	if err != nil || to.Tag() == "" {
		return
	}
	tag := to.Tag()
	if r.StatusCode == 199 {
		if b.c.seen199 == nil {
			b.c.seen199 = map[string]bool{}
		}
		b.c.seen199[tag] = true
		return
	}
	if b.early == nil {
		b.early = map[int][]string{}
	}
	if !slices.Contains(b.early[n], tag) {
		b.early[n] = append(b.early[n], tag)
	}
}

// ended returns the early dialogs of hop n that its final response r ends,
// as 199 responses to send if r is not passed on (RFC 6228 §6). Caller holds
// mu.
func (b *branch) ended(n int, r *sip.Message) []early199 {
	c := b.c
	if !c.p.cfg.EarlyDialogTerminated || !c.invite || !c.wants199() {
		return nil
	}
	var out []early199
	for _, tag := range b.early[n] {
		out = append(out, early199{tag, causeOf(r)})
	}
	delete(b.early, n)
	return out
}

// wants199 is RFC 6228 §6: the caller supports 199 and has not required
// reliable provisional responses. Caller holds mu.
func (c *respContext) wants199() bool {
	req := c.tx.Req
	if to, err := sip.ParseNameAddr(req.Get("To")); err != nil || to.Tag() != "" {
		return false // not an initial request
	}
	has := func(name, tag string) bool {
		l, _ := req.List(name)
		return slices.ContainsFunc(l, func(s string) bool { return strings.EqualFold(s, tag) })
	}
	return has("Supported", "199") && !has("Require", "100rel") && !has("Proxy-Require", "100rel")
}

// send199 sends a 199 for each early dialog ended, unless one was sent for it
// already or a final response went (RFC 6228 §6). It contains the To tag of
// the early dialog and a Reason with the response that ended it; no Contact,
// Record-Route or option tags.
func (c *respContext) send199(list []early199) {
	if len(list) == 0 {
		return
	}
	for _, e := range list {
		c.mu.Lock()
		if c.done || c.answered || c.seen199[e.tag] {
			c.mu.Unlock()
			continue
		}
		if c.seen199 == nil {
			c.seen199 = map[string]bool{}
		}
		c.seen199[e.tag] = true
		onResponse := c.d.OnResponse
		c.mu.Unlock()
		r := sip.NewResponse(c.tx.Req, 199, e.tag)
		r.Add("Reason", e.reason)
		if onResponse != nil {
			onResponse(r, true)
		}
		c.tx.Respond(r)
	}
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

// end runs the cleanup once, however the request finished. Branches being
// cancelled keep their §9.1 timer, so that their clients end.
func (c *respContext) end() {
	c.mu.Lock()
	if c.done {
		c.mu.Unlock()
		return
	}
	c.done = true
	for _, b := range c.branches {
		b.stopHopTimers()
		if b.timerC != nil {
			b.timerC.Stop()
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
