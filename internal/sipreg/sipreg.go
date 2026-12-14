// Package sipreg keeps one registration of a UA with a registrar (RFC 3261
// §10.2): REGISTER, answering digest challenges (§22.2), refreshing before
// the binding expires (§10.2.4), retrying after failures (§10.2.7) and
// removing the binding when stopped (§10.2.2).
//
// It holds no IMS logic: the role decides when to register and what a
// registration means for its calls.
package sipreg

import (
	"context"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"time"

	"vectorcore-ims/internal/sip"
	"vectorcore-ims/internal/transport"
	"vectorcore-ims/internal/txn"
)

// Layer is what the client needs of a transaction layer. *txn.Layer
// implements it.
type Layer interface {
	Via(d transport.Dest, branch string) sip.Via
	Send(req *sip.Message, dest transport.Dest, timers txn.Timers, cb txn.Callbacks) (*txn.Client, error)
}

// Config is one registration. Every field is required unless noted.
type Config struct {
	Registrar string // Request-URI of the REGISTER: the registrar's domain (§10.2)
	AOR       string // address-of-record, in To and From (§10.2)
	Contact   string // our contact URI (§10.2.1)
	// User and Password answer 401/407 challenges; "" for none.
	User, Password string
	// Expires is asked for (§10.2.1.1); RefreshBefore is how long before
	// the binding expires it is refreshed (§10.2.4 "before the expiration
	// interval has elapsed": the margin is configured).
	Expires, RefreshBefore time.Duration
	// Retry is the wait after a failure, doubled after each one up to
	// RetryMax (§10.2.7: "no specific interval is mandated").
	Retry, RetryMax time.Duration
	Timers          txn.Timers
	// Resolve gives where the REGISTER goes, tried in turn.
	Resolve func() []transport.Dest
}

// State of a registration.
type State string

// The states.
const (
	Registering  State = "registering"  // the first REGISTER is under way
	Registered   State = "registered"   // the last REGISTER got a 2xx
	Failed       State = "failed"       // the last REGISTER failed; retried later
	Unregistered State = "unregistered" // stopped
)

// Status is a snapshot.
type Status struct {
	State   State
	Until   time.Time // the binding is valid until then (zero: none)
	Code    int       // the last final response, 0 for none or no response
	Reason  string    // why the last attempt failed
	Changed time.Time // when State last changed
}

// Client keeps one registration.
type Client struct {
	cfg   Config
	layer Layer
	log   *slog.Logger
	ev    chan func()
	quit  chan struct{}
	done  chan struct{}

	mu     sync.Mutex // guards status
	status Status

	// Used only on the client's goroutine.
	callID, tag string
	cseq        uint32
	expires     time.Duration // asked for; raised by 423 (§10.2.8)
	wait        time.Duration // the next retry wait
	timer       *time.Timer
	client      *txn.Client // the REGISTER under way
	authed      bool        // the current REGISTER answered a challenge
	stopping    bool
	stopped     chan struct{} // closed once the removing REGISTER is answered
}

// Start begins registering.
func Start(cfg Config, layer Layer, log *slog.Logger) *Client {
	c := &Client{cfg: cfg, layer: layer, log: log, ev: make(chan func(), 16), quit: make(chan struct{}), done: make(chan struct{}),
		// §10.2.4 — the same Call-ID for all registrations of a boot cycle.
		callID: sip.NewTag(), tag: sip.NewTag(), expires: cfg.Expires, wait: cfg.Retry}
	c.status = Status{State: Registering, Changed: time.Now()}
	go c.run()
	c.post(func() { c.register(c.expires) })
	return c
}

func (c *Client) run() {
	defer close(c.done)
	for {
		select {
		case f := <-c.ev:
			f()
		case <-c.quit:
			return
		}
	}
}

func (c *Client) post(f func()) {
	select {
	case c.ev <- f:
	case <-c.done:
	}
}

func (c *Client) after(d time.Duration, f func()) {
	if c.timer != nil {
		c.timer.Stop()
	}
	c.timer = time.AfterFunc(d, func() { c.post(f) })
}

// Status returns a snapshot.
func (c *Client) Status() Status {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.status
}

// Valid reports whether a binding is in place now: a 2xx was received and it
// has not expired. A refresh may be failing meanwhile.
func (c *Client) Valid() bool {
	s := c.Status()
	return time.Now().Before(s.Until)
}

func (c *Client) set(f func(*Status)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	old := c.status.State
	f(&c.status)
	if c.status.State != old {
		c.status.Changed = time.Now()
	}
}

// Stop removes the binding, if there is one (§10.2.2: Expires 0), and waits
// for the answer or ctx. Nothing is sent after it returns.
func (c *Client) Stop(ctx context.Context) {
	ch := make(chan struct{})
	c.post(func() {
		c.stopping = true
		if c.timer != nil {
			c.timer.Stop()
		}
		if c.client != nil {
			c.client.Destroy()
			c.client = nil
		}
		c.stopped = ch
		if c.Valid() {
			c.register(0)
			return
		}
		close(ch)
	})
	select {
	case <-ch:
	case <-ctx.Done():
	case <-c.done:
	}
	close(c.quit)
	<-c.done
	c.set(func(s *Status) { s.State, s.Until = Unregistered, time.Time{} })
}

// request builds a REGISTER (§10.2) asking for exp.
func (c *Client) request(exp time.Duration) *sip.Message {
	c.cseq++
	m := &sip.Message{Method: "REGISTER", RequestURI: c.cfg.Registrar}
	m.Add("Max-Forwards", "70")
	m.Add("From", "<"+c.cfg.AOR+">;tag="+c.tag)
	m.Add("To", "<"+c.cfg.AOR+">")
	m.Add("Call-ID", c.callID)
	m.Add("CSeq", strconv.Itoa(int(c.cseq))+" REGISTER")
	m.Add("Contact", "<"+c.cfg.Contact+">")
	m.Add("Expires", strconv.Itoa(int(exp/time.Second)))
	return m
}

// register sends a REGISTER asking for exp (0 removes the binding).
func (c *Client) register(exp time.Duration) {
	c.authed = false
	c.send(c.request(exp), c.cfg.Resolve())
}

// send tries the addresses in turn (RFC 3263 §4.3).
func (c *Client) send(req *sip.Message, dests []transport.Dest) {
	for i, d := range dests {
		out := req.Clone()
		out.Prepend("Via", c.layer.Via(d, sip.NewBranch()).String())
		rest := dests[i+1:]
		var cl *txn.Client
		cl, err := c.layer.Send(out, d, c.cfg.Timers, txn.Callbacks{
			Response: func(r *sip.Message) { c.post(func() { c.response(cl, req, r) }) },
			Failed: func(error) {
				c.post(func() {
					if c.client != cl {
						return
					}
					c.client = nil
					if len(rest) > 0 {
						c.send(req, rest)
						return
					}
					c.failed(0, "no response", 0)
				})
			},
		})
		if err == nil {
			c.client = cl
			return
		}
	}
	c.failed(0, "not sent: no address for the registrar", 0)
}

func (c *Client) response(cl *txn.Client, req, r *sip.Message) {
	if c.client != cl || r.StatusCode < 200 {
		return
	}
	c.client = nil
	code := r.StatusCode
	exp, _ := strconv.Atoi(req.Get("Expires"))
	switch {
	case c.stopping && code != 401 && code != 407:
		c.finishStop()
	case code < 300:
		c.registered(r, time.Duration(exp)*time.Second)
	case (code == 401 || code == 407) && c.cfg.User != "" && !c.authed:
		// §22.2 — answered once; a second challenge for the same REGISTER
		// means the credentials are refused.
		ch, au := "WWW-Authenticate", "Authorization"
		if code == 407 {
			ch, au = "Proxy-Authenticate", "Proxy-Authorization"
		}
		v, ok := sip.DigestAnswer(r.Get(ch), "REGISTER", c.cfg.Registrar, c.cfg.User, c.cfg.Password)
		if !ok {
			c.failed(code, "challenge cannot be answered", 0)
			return
		}
		// A removing REGISTER asks for 0 again.
		if c.stopping {
			exp = 0
		}
		next := c.request(time.Duration(exp) * time.Second)
		next.Add(au, v)
		c.authed = true
		c.send(next, c.cfg.Resolve())
	case code == 423:
		// §10.2.8 — again with at least Min-Expires.
		minimum, err := strconv.Atoi(strings.TrimSpace(r.Get("Min-Expires")))
		if err != nil || time.Duration(minimum)*time.Second <= c.expires {
			c.failed(code, "423 without a usable Min-Expires", 0)
			return
		}
		c.expires = time.Duration(minimum) * time.Second
		c.register(c.expires)
	default:
		c.failed(code, strconv.Itoa(code)+" "+r.Reason, retryAfter(r))
	}
}

// finishStop: the removing REGISTER was answered (or failed).
func (c *Client) finishStop() {
	if c.stopped != nil {
		close(c.stopped)
		c.stopped = nil
	}
}

// registered: a 2xx. §10.2.4 — the expiry of our binding is its Contact's
// expires parameter, else the Expires header field; failing both, what we
// asked for.
func (c *Client) registered(r *sip.Message, asked time.Duration) {
	granted := asked
	if v, err := strconv.Atoi(strings.TrimSpace(r.Get("Expires"))); err == nil {
		granted = time.Duration(v) * time.Second
	}
	ours, _ := sip.ParseURI(c.cfg.Contact)
	list, _ := r.List("Contact")
	for _, v := range list {
		n, err := sip.ParseNameAddr(v)
		if err != nil {
			continue
		}
		u, err := sip.ParseURI(n.URI)
		if err != nil || !sameContact(u, ours) {
			continue
		}
		if e, ok := n.Params.Get("expires"); ok {
			if x, err := strconv.Atoi(e); err == nil {
				granted = time.Duration(x) * time.Second
			}
		}
	}
	if granted <= 0 {
		c.failed(r.StatusCode, "the registrar kept no binding", 0)
		return
	}
	c.wait = c.cfg.Retry
	c.set(func(s *Status) {
		s.State, s.Until, s.Code, s.Reason = Registered, time.Now().Add(granted), r.StatusCode, ""
	})
	refresh := granted - c.cfg.RefreshBefore
	if refresh <= 0 {
		// The registrar granted less than RefreshBefore: half the interval
		// (local choice; still before it elapses, §10.2.4).
		refresh = granted / 2
	}
	c.after(refresh, func() { c.register(c.expires) })
}

// failed schedules the next attempt. The binding, if any, stays valid until
// it expires.
func (c *Client) failed(code int, why string, after time.Duration) {
	if c.stopping {
		c.finishStop()
		return
	}
	c.set(func(s *Status) {
		s.State, s.Code, s.Reason = Failed, code, why
		if !time.Now().Before(s.Until) {
			s.Until = time.Time{}
		}
	})
	c.log.Warn("registration failed", "aor", c.cfg.AOR, "code", code, "why", why)
	wait := c.wait
	if after > wait {
		wait = after
	}
	c.wait = min(2*c.wait, c.cfg.RetryMax)
	c.after(wait, func() { c.register(c.expires) })
}

// retryAfter is the Retry-After of a response in seconds (RFC 3261 §20.33),
// or 0.
func retryAfter(r *sip.Message) time.Duration {
	v, _, _ := strings.Cut(r.Get("Retry-After"), ";")
	v, _, _ = strings.Cut(v, "(")
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || n <= 0 {
		return 0
	}
	return time.Duration(n) * time.Second
}

// sameContact compares the parts of two SIP URIs that name a binding (RFC
// 3261 §19.1.4: user case-sensitive, host case-insensitive, port and
// transport).
func sameContact(a, b sip.URI) bool {
	ta, _ := a.Params.Get("transport")
	tb, _ := b.Params.Get("transport")
	return a.Scheme == b.Scheme && a.User == b.User && strings.EqualFold(a.Host, b.Host) && a.Port == b.Port &&
		strings.EqualFold(ta, tb)
}
