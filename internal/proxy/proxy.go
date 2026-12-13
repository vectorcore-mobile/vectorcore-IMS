// Package proxy is a transaction-stateful SIP proxy core (RFC 3261 §16 as
// changed by RFC 6026 and RFC 4320). It forwards a request to one target, or
// forks it to several (RFC 3261 §16.6): in parallel, in waves tried in turn,
// or both. Each target may have several addresses, tried in turn.
package proxy

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"time"

	"vectorcore-ims/internal/sip"
	"vectorcore-ims/internal/transport"
	"vectorcore-ims/internal/txn"
)

// Hop is one address to try.
type Hop struct {
	Dest   transport.Dest
	Timers txn.Timers
	// Route, if not nil, replaces the Route list of the request sent to this hop.
	Route []string
	// RequestURI, if not "", replaces the Request-URI of the request sent to this hop.
	RequestURI string
	// Edit, if set, changes the copy of the request sent to this hop, after
	// Route and RequestURI are applied and before Via is added.
	Edit func(m *sip.Message)
	// Timeout, if not 0, is how long to wait for a final response from this hop
	// before giving it up and trying the next, like a transport timeout. A
	// request other than INVITE is dropped without a CANCEL (RFC 3261 §9.1
	// cancels only INVITE). An INVITE hop gets a CANCEL if it sent a
	// provisional, or else when it does, and its late responses are handled
	// as for Wait.
	Timeout time.Duration
	// Wait, if not 0, is how long to wait for any response from this hop, a
	// 100 included. Without one the hop is given up and the next tried, for an
	// INVITE too: as no CANCEL may go before a provisional response (RFC 3261
	// §9.1), a provisional that comes later is answered with a CANCEL, and a
	// 2xx goes to Decision.Abandoned; without one it is passed on like any
	// 2xx (RFC 3261 §16.7 step 5), even after a final response, and the hop
	// tried since is cancelled.
	Wait time.Duration
	// Waited, if set, is asked when Wait has passed: false keeps waiting for
	// this hop (until its transaction ends).
	Waited func() bool
}

// Target is one destination of a forked request: its hops are tried in turn,
// as Decision.Hops are. Targets with the same Wave are tried in parallel; the
// next Wave (by value) starts when every target of the one before has failed
// (RFC 3261 §16.6, §16.7).
type Target struct {
	Hops []Hop
	Wave int
}

// Request is a received request, after RFC 3261 §16.4.
type Request struct {
	Src transport.Source
	// Msg is a copy that Route may change. The proxy then updates Max-Forwards,
	// Via and strict routing itself.
	Msg *sip.Message
	// OwnRoute is the Route value naming this proxy that was removed, or "".
	OwnRoute string
}

// Decision says what to do with a request.
type Decision struct {
	Reject int    // answer with this code instead of forwarding
	Why    string // reason for Reject, for the log only
	Hops   []Hop  // addresses to try, in order
	// Targets, if not empty, are used instead of Hops: the request is forked.
	// After a 2xx (INVITE) the other targets get a CANCEL with the Reason
	// "Call completed elsewhere"; after a 6xx, one with the 6xx (TS 24.229
	// §5.4.3.3, RFC 3326). A non-INVITE returns the first 2xx only.
	Targets     []Target
	RecordRoute string // full value to add, or ""
	// OnResponse may change a response before it is sent. local is true for one
	// made here. A repeated 2xx to INVITE reaches it again, even after OnDone.
	OnResponse func(m *sip.Message, local bool)
	// Hold, if set, sees each 101-299 response before OnResponse. It may block
	// and may change the response:
	// later responses wait, in order. Another value than 0 means: do not pass
	// this response on; cancel, and answer the request with that code instead.
	Hold func(m *sip.Message) (code int)
	// Abandoned gets every 2xx to an INVITE that is not passed on because the
	// request was given up (Decision.Started, Decision.Hold, or a hop given up
	// by Hop.Wait). It must acknowledge and end that dialog. Without it, the
	// 2xx of a hop given up by Hop.Wait is passed on.
	Abandoned func(m *sip.Message)
	// Started gets a function that gives the request up with a code. It does
	// nothing once the request has finished. reason, if not empty, is the Reason
	// (RFC 3326) of the CANCEL.
	Started func(abort func(code int, reason string))
	// TryNext reports whether a final response means: try the next hop of
	// the same target. A 503 always does.
	TryNext func(code int) bool
	// NoAnswer, if not 0, is sent when no hop answered, instead of 408 or 500.
	NoAnswer int
	// Recover, if set, is asked before a failure is passed on: when a hop
	// answered with a final response that is not tried further, or no hop is
	// left. last is that response (the best of every target's, RFC 3261 §16.7
	// step 6; nil after errors or timeouts only); heard tells whether the last
	// hop of any target sent a provisional response. With ok it returns a
	// new request (as Route would leave it) and decision to go on with; that
	// decision replaces this one, Started excepted. Not asked once the request
	// is being cancelled. It runs on a goroutine of its own and may block; a
	// CANCEL that comes meanwhile is answered 487 when it returns.
	Recover func(last *sip.Message, heard bool) (m *sip.Message, d Decision, ok bool)
	// OnDone is called once when the request is finished.
	OnDone func()
}

// Router holds the behaviour of one role. It may block.
type Router interface {
	// Local reports whether a URI names this proxy.
	Local(u sip.URI) bool
	Route(req *Request) Decision
}

// Config configures a Proxy. TimerC and Schemes are required.
type Config struct {
	TimerC    time.Duration
	Supported []string // option tags allowed in Proxy-Require
	Schemes   []string // Request-URI schemes understood, lower case
	// MaxBreadth, if not 0, applies RFC 5393 to every request with a
	// context: the maximum Incoming Max-Breadth, and the value added when a
	// request has none. A forking proxy must apply it.
	MaxBreadth int
	// EarlyDialogTerminated sends 199 responses (RFC 6228 §6) for early
	// dialogs ended by a final response that is not passed on at once.
	EarlyDialogTerminated bool
}

// Proxy implements txn.Core.
type Proxy struct {
	cfg    Config
	router Router
	log    *slog.Logger
	layer  *txn.Layer
	send   txn.Sender

	mu       sync.Mutex
	contexts map[*txn.Server]*respContext
}

// New creates a Proxy. Attach must be called before it gets requests.
func New(cfg Config, router Router, log *slog.Logger) (*Proxy, error) {
	// RFC 3261 §16.6 item 11 and TS 24.229 §7.7 table 7.7.1 — more than 3 minutes.
	if cfg.TimerC <= 3*time.Minute {
		return nil, errors.New("proxy: timer_c must be more than 3m")
	}
	if len(cfg.Schemes) == 0 || router == nil {
		return nil, errors.New("proxy: schemes and router are required")
	}
	if cfg.MaxBreadth < 0 {
		return nil, errors.New("proxy: max_breadth must not be negative")
	}
	return &Proxy{cfg: cfg, router: router, log: log, contexts: map[*txn.Server]*respContext{}}, nil
}

// Attach connects the layers below.
func (p *Proxy) Attach(l *txn.Layer, s txn.Sender) { p.layer, p.send = l, s }

// Active returns the number of requests in progress.
func (p *Proxy) Active() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.contexts)
}

// check is RFC 3261 §16.3. It returns 0 when the request is acceptable.
func (p *Proxy) check(m *sip.Message) (code int, unsupported []string) {
	_, method, err := m.CSeq()
	if err != nil || method != m.Method {
		return 400, nil
	}
	for _, h := range []string{"To", "From", "Call-ID", "CSeq"} {
		if m.Count(h) != 1 || m.Get(h) == "" {
			return 400, nil
		}
	}
	for _, h := range []string{"To", "From"} {
		if _, err := sip.ParseNameAddr(m.Get(h)); err != nil {
			return 400, nil
		}
	}
	routes, err := m.List("Route")
	if err != nil {
		return 400, nil
	}
	for _, r := range routes {
		if _, err := sip.ParseNameAddr(r); err != nil {
			return 400, nil
		}
	}
	u, err := sip.ParseURI(m.RequestURI)
	if err != nil {
		return 400, nil
	}
	if !contains(p.cfg.Schemes, u.Scheme) {
		return 416, nil
	}
	if n := m.Count("Max-Forwards"); n > 1 {
		return 400, nil
	} else if n == 1 {
		// RFC 3261 §20.22 — 0 to 255.
		v, err := strconv.ParseUint(m.Get("Max-Forwards"), 10, 8)
		if err != nil {
			return 400, nil
		}
		if v == 0 {
			return 483, nil
		}
	}
	tags, err := m.List("Proxy-Require")
	if err != nil {
		return 400, nil
	}
	for _, t := range tags {
		if !contains(p.cfg.Supported, t) {
			unsupported = append(unsupported, t)
		}
	}
	if unsupported != nil {
		return 420, unsupported
	}
	return 0, nil
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if strings.EqualFold(x, s) {
			return true
		}
	}
	return false
}

// preprocess is RFC 3261 §16.4. It changes m, which is our copy.
func (p *Proxy) preprocess(src transport.Source, m *sip.Message) (own string) {
	routes, _ := m.List("Route")
	u, _ := sip.ParseURI(m.RequestURI)
	_, lr := u.Params.Get("lr")
	if len(routes) > 0 && lr && u.IsSIP() && p.router.Local(u) {
		// The sender is a strict router: the real target is the last Route.
		last, _ := sip.ParseNameAddr(routes[len(routes)-1])
		own = m.RequestURI
		m.RequestURI = last.URI
		routes = routes[:len(routes)-1]
		m.SetList("Route", routes)
		u, _ = sip.ParseURI(m.RequestURI)
	}
	if maddr, ok := u.Params.Get("maddr"); ok && u.IsSIP() && p.router.Local(sip.URI{Scheme: u.Scheme, Host: maddr, Port: u.Port}) {
		port, network := u.Port, "udp"
		if port == 0 {
			port = 5060
		}
		if t, ok := u.Params.Get("transport"); ok {
			network = strings.ToLower(t)
		}
		if port == int(src.Local.Port()) && network == src.Network {
			u.Params.Del("maddr")
			u.Params.Del("transport")
			u.Port = 0
			m.RequestURI = u.String()
		}
	}
	if len(routes) > 0 {
		first, _ := sip.ParseNameAddr(routes[0])
		if fu, err := sip.ParseURI(first.URI); err == nil && fu.IsSIP() && p.router.Local(fu) {
			own = first.URI
			m.SetList("Route", routes[1:])
		}
	}
	return own
}

// prepare is RFC 3261 §16.6 items 3, 4 and 6, done once per request.
func prepare(m *sip.Message, recordRoute string) {
	if n, err := strconv.Atoi(m.Get("Max-Forwards")); err == nil {
		m.Set("Max-Forwards", strconv.Itoa(n-1))
	} else {
		m.Add("Max-Forwards", "70") // item 3
	}
	if recordRoute != "" {
		m.Prepend("Record-Route", recordRoute)
	}
	routes, _ := m.List("Route")
	if len(routes) == 0 {
		return
	}
	first, err := sip.ParseNameAddr(routes[0])
	if err != nil {
		return
	}
	u, _ := sip.ParseURI(first.URI)
	if _, lr := u.Params.Get("lr"); lr {
		return
	}
	// Item 6 — the next hop is a strict router.
	m.SetList("Route", append(routes[1:], "<"+m.RequestURI+">"))
	m.RequestURI = first.URI
}

// Request implements txn.Core.
func (p *Proxy) Request(tx *txn.Server) {
	if tx.Req.Method == "CANCEL" {
		p.cancel(tx)
		return
	}
	if code, unsupported := p.check(tx.Req); code != 0 {
		r := sip.NewResponse(tx.Req, code, tx.Tag)
		if unsupported != nil {
			r.Add("Unsupported", strings.Join(unsupported, ", "))
		}
		tx.Respond(r)
		return
	}
	c := &respContext{p: p, tx: tx, invite: tx.Req.Method == "INVITE"}
	p.mu.Lock()
	p.contexts[tx] = c
	p.mu.Unlock()

	req := &Request{Src: tx.Src, Msg: tx.Req.Clone()}
	req.OwnRoute = p.preprocess(tx.Src, req.Msg)
	d := p.router.Route(req)
	c.run(req.Msg, d)
}

// cancel is RFC 3261 §16.10.
func (p *Proxy) cancel(tx *txn.Server) {
	if inv := p.layer.FindInvite(tx.Req); inv != nil {
		tx.Reply(200)
		// Mark first, then look: a context created in between sees the mark.
		inv.CancelEarly()
		p.mu.Lock()
		c := p.contexts[inv]
		p.mu.Unlock()
		if c != nil {
			c.cancelled(reasons(tx.Req))
		}
		return
	}
	// Not ours to answer: forward without state, then forget it.
	p.stateless(tx.Src, tx.Req)
	tx.Terminate()
}

// reasons returns the Reason header field values of m, as received (one
// header field may hold several, RFC 3326 §2).
func reasons(m *sip.Message) []string {
	var out []string
	for _, h := range m.Headers {
		if strings.EqualFold(h.Name, "Reason") {
			out = append(out, h.Value)
		}
	}
	return out
}

// ACK implements txn.Core. The ACK for a 2xx has no transaction.
func (p *Proxy) ACK(src transport.Source, m *sip.Message) { p.stateless(src, m) }

// stateless forwards ACK and unmatched CANCEL (RFC 3261 §16.11).
func (p *Proxy) stateless(src transport.Source, in *sip.Message) {
	if code, _ := p.check(in); code != 0 {
		p.log.Debug("stateless request dropped", "method", in.Method, "code", code)
		return
	}
	req := &Request{Src: src, Msg: in.Clone()}
	req.OwnRoute = p.preprocess(src, req.Msg)
	d := p.router.Route(req)
	if d.OnDone != nil {
		defer d.OnDone()
	}
	hops := d.Hops
	if len(d.Targets) > 0 {
		hops = d.Targets[0].Hops // a request without a context is not forked
	}
	if d.Reject != 0 || len(hops) == 0 {
		return
	}
	prepare(req.Msg, d.RecordRoute)
	// §16.11 — the branch must be the same for a retransmission.
	top, err := in.TopVia()
	if err != nil {
		return
	}
	n, _, _ := in.CSeq()
	from, _ := sip.ParseNameAddr(in.Get("From"))
	to, _ := sip.ParseNameAddr(in.Get("To"))
	seed := top.SentBy() + "|" + top.Branch()
	if !strings.HasPrefix(top.Branch(), sip.BranchCookie) {
		seed = strings.Join([]string{top.String(), to.Tag(), from.Tag(), in.Get("Call-ID"), strconv.Itoa(int(n)), in.RequestURI}, "|")
	}
	sum := sha256.Sum256([]byte(seed))
	via := p.layer.Via(hops[0].Dest, sip.BranchCookie+hex.EncodeToString(sum[:16]))
	req.Msg.Prepend("Via", via.String())
	p.send.Send(hops[0].Dest, req.Msg.Bytes(), func(err error) {
		p.log.Debug("stateless forward failed", "method", in.Method, "err", err)
	})
}
