package h248

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Controller is the MGC side of H.248 over SCTP (H.248.4): gateways open
// associations to it (TS 29.332 table A.12/1), and it runs the transactions
// both ways (H.248.1 §8, with H.248.4 §6 to §9 in place of Annex D).
//
// What the commands mean is for the caller: it sends requests with
// Gateway.Request and answers the gateway's requests in Config.Handler.
type Controller struct {
	cfg  Config
	log  *slog.Logger
	gws  []*Gateway
	tid  atomic.Uint32
	ln   listener
	lnMu sync.Mutex
}

// Config is the controller's settings.
type Config struct {
	// MID is ours: H.248.1 §8.3 — the same in every message for the whole
	// control association. Annex B.2 mId form, e.g. "<mgcf.example.net>".
	MID string
	// Version is the H.248.1 version we write; TS 29.332 §A.3: version 2.
	Version int
	// Listen and Port are where gateways connect (H.248.4 §1: 2944 for text).
	Listen []netip.Addr
	Port   uint16
	// Streams is the number of SCTP streams offered each way. TS 29.332
	// table A.12/1 NOTE 1: one ("Single-Stream Mode") is the default.
	Streams uint16
	// Profiles are the ServiceChangeProfiles ("name/version") a gateway may
	// register with, the preferred first (TS 29.332 §A.17.1.2, table A.1/1).
	Profiles []string
	Gateways []GatewayConfig
	Timers   Timers
	// Handler answers a request from a gateway: the actions of the reply, or
	// a transaction error. ctx ends when the association does.
	Handler func(ctx context.Context, gw *Gateway, req *Transaction) ([]*Action, *Error)
	OnEvent func(Event)
	Log     *slog.Logger
}

// GatewayConfig is a gateway allowed to connect, known by its addresses.
type GatewayConfig struct {
	Name  string
	Addrs []netip.Addr
}

// Timers of the transactions. H.248.1 leaves the values to provisioning
// (§8.2.3, Annex D.1.3; TS 29.332 table A.10/7 "Provisioned").
type Timers struct {
	// Retransmit is the wait before a request without an answer is sent
	// again the first time, RetransmitLong between later repeats: H.248.4 §8,
	// "The first retransmission of a request can occur after a short
	// interval. If additional retransmissions are required, a longer time
	// interval is recommended".
	Retransmit, RetransmitLong time.Duration
	// Max is T-MAX (Annex D.1.5): with nothing heard from the gateway for
	// this long, the request has failed.
	Max time.Duration
	// Pending is the wait after a TransactionPending before the request is
	// repeated (Annex D.1.4 "a different repetition timer"; H.248.1 §E.2.1.5
	// MGProvisionalResponseTimerValue).
	Pending time.Duration
	// PendingLimit is how many TransactionPendings a request may get
	// (§E.2.1.8 MGOriginatedPendingLimit); one more and it has failed.
	PendingLimit int
	// ReplyPending is how long we may take to answer a gateway's request
	// before we send TransactionPending, and again at this interval (§8.2.3;
	// §E.2.1.6 MGCProvisionalResponseTimerValue).
	ReplyPending time.Duration
	// Long is LONG-TIMER (Annex D.1.1, H.248.4 §6): how long the replies we
	// sent are kept to answer a repeated request without running it again.
	Long time.Duration
	// RestoreWait is Tw (Q.1950 §9.1.2.1): after an association comes up,
	// how long to wait for the gateway to register or report itself before
	// we send MGCF Restoration. Zero: we never do (the procedure is optional,
	// TS 29.332 table A.17.1/1).
	RestoreWait time.Duration
}

// Check reports timers that are missing or out of order.
func (t Timers) Check() error {
	var errs []error
	for name, d := range map[string]time.Duration{"retransmit": t.Retransmit, "retransmit_long": t.RetransmitLong,
		"max": t.Max, "pending": t.Pending, "reply_pending": t.ReplyPending, "long": t.Long} {
		if d <= 0 {
			errs = append(errs, fmt.Errorf("%s must be more than zero", name))
		}
	}
	if t.RestoreWait < 0 {
		errs = append(errs, errors.New("restore_wait must not be negative"))
	}
	if t.PendingLimit < 1 {
		errs = append(errs, errors.New("pending_limit must be at least 1"))
	}
	if t.RetransmitLong < t.Retransmit {
		errs = append(errs, errors.New("retransmit_long must not be shorter than retransmit"))
	}
	if t.Max <= t.RetransmitLong || t.Max <= t.Pending {
		errs = append(errs, errors.New("max must be longer than retransmit_long and pending"))
	}
	// Annex D.1.5: "the LONG-TIMER value is obtained by adding to T-MAX the
	// maximum propagation delay in the network".
	if t.Long <= t.Max {
		errs = append(errs, errors.New("long must be longer than max"))
	}
	return errors.Join(errs...)
}

func (c *Config) check() error {
	var errs []error
	if c.MID == "" {
		errs = append(errs, errors.New("mid is empty"))
	} else if p := (&parser{b: []byte(c.MID)}); func() bool { v, err := p.mid(); return err != nil || v != c.MID }() {
		errs = append(errs, fmt.Errorf("mid %q is not an H.248 mId", c.MID))
	}
	if c.Version < 1 || c.Version > 99 {
		errs = append(errs, fmt.Errorf("version %d", c.Version))
	}
	if len(c.Listen) == 0 || c.Port == 0 || c.Streams == 0 {
		errs = append(errs, errors.New("listen, port and streams are needed"))
	}
	if len(c.Profiles) == 0 {
		errs = append(errs, errors.New("no profile"))
	}
	for _, p := range c.Profiles {
		// Annex B.2 serviceChangeProfile = ProfileToken EQUAL NAME SLASH Version
		name, ver, ok := strings.Cut(p, "/")
		if !ok || !allSafe(name) || strings.ContainsAny(name, "/*$") || !isAlpha(name[0]) || len(ver) < 1 || len(ver) > 2 || strings.Trim(ver, "0123456789") != "" {
			errs = append(errs, fmt.Errorf("profile %q is not name/version", p))
		}
	}
	if c.Handler == nil {
		errs = append(errs, errors.New("no handler"))
	}
	if err := c.Timers.Check(); err != nil {
		errs = append(errs, err)
	}
	names := map[string]bool{}
	addrs := map[netip.Addr]string{}
	for _, g := range c.Gateways {
		if g.Name == "" || names[g.Name] {
			errs = append(errs, fmt.Errorf("gateway name %q empty or twice", g.Name))
		}
		names[g.Name] = true
		if len(g.Addrs) == 0 {
			errs = append(errs, fmt.Errorf("gateway %s has no address", g.Name))
		}
		for _, a := range g.Addrs {
			if o, ok := addrs[a.Unmap()]; ok {
				errs = append(errs, fmt.Errorf("address %s is in gateways %s and %s", a, o, g.Name))
			}
			addrs[a.Unmap()] = g.Name
		}
	}
	return errors.Join(errs...)
}

// Event tells the caller what happened to a gateway.
type Event struct {
	Kind    EventKind
	Gateway string // empty for an association from an unknown address
	Text    string
	// Of a service change: its method and reason code; Forced for Forced
	// (connections are gone now, not drained); for EventTermination the
	// terminations, their context, and whether they are back in service.
	Method    string
	Reason    int
	Forced    bool
	Terms     []string
	Context   ContextID
	InService bool
}

type EventKind int

const (
	EventUp           EventKind = iota + 1 // association up
	EventDown                              // association ended
	EventRejected                          // association from an address of no gateway
	EventError                             // something received that could not be used
	EventRegistered                        // the gateway registered or was restored: in service
	EventOutOfService                      // the gateway goes out of service (Graceful or Forced)
	EventTermination                       // terminations out of or back in service
)

// Errors of Request.
var (
	ErrNotConnected = errors.New("h248: gateway not connected")
	ErrDown         = errors.New("h248: association ended before the reply")
	ErrTimeout      = errors.New("h248: no reply (T-MAX)")
	ErrPendingLimit = errors.New("h248: too many TransactionPending")
	ErrVersion      = errors.New("h248: version not supported")
)

// Gateway is a media gateway and its association, if any.
type Gateway struct {
	c   *Controller
	cfg GatewayConfig

	mu      sync.Mutex
	as      *assoc
	mid     string
	out     map[uint32]chan *Transaction
	answers map[uint32]*answer
	since   time.Time

	registered, inService bool
	restored              bool // registered or restored since we started
	negotiated            int  // H.248.1 §11.3 version; 0 before any
	profile               string
	regAt                 time.Time
	tw                    *time.Timer

	Counters GatewayCounters
}

// GatewayCounters count transactions with a gateway.
type GatewayCounters struct {
	Requests, Replies, Retransmits, Failed atomic.Uint64 // ours
	Received, Repeated, Bad                atomic.Uint64 // theirs
}

type assoc struct {
	conn   conn
	closed chan struct{}
	ctx    context.Context
	cancel context.CancelFunc
}

// answer is a request from the gateway: running (reply nil) or answered.
type answer struct {
	reply  []byte
	stream uint16
}

// New makes a controller; Run starts it.
func New(cfg Config) (*Controller, error) {
	if err := cfg.check(); err != nil {
		return nil, err
	}
	c := &Controller{cfg: cfg, log: cfg.Log}
	if c.log == nil {
		c.log = slog.New(slog.DiscardHandler)
	}
	// Transaction ids are ours to choose (Annex D.1.2.1); 0 is the id of an
	// error reply to a request without one (§8.1.1). A random start keeps a
	// restarted MGCF from reusing ids a gateway still remembers for
	// LONG-TIMER and answering a new request with an old reply.
	c.tid.Store(rand.Uint32N(1 << 30))
	for _, g := range cfg.Gateways {
		c.gws = append(c.gws, &Gateway{c: c, cfg: g, out: map[uint32]chan *Transaction{}, answers: map[uint32]*answer{}})
	}
	return c, nil
}

func (c *Controller) nextID() uint32 {
	for {
		if id := c.tid.Add(1); id != 0 {
			return id
		}
	}
}

func (c *Controller) event(e Event) {
	lvl := slog.LevelInfo
	if e.Kind == EventRejected || e.Kind == EventError {
		lvl = slog.LevelWarn
	}
	c.log.Log(context.Background(), lvl, "h248: "+e.Text, "gateway", e.Gateway)
	if c.cfg.OnEvent != nil {
		c.cfg.OnEvent(e)
	}
}

// Gateways returns the configured gateways.
func (c *Controller) Gateways() []*Gateway { return c.gws }

// Gateway returns a gateway by name, or nil.
func (c *Controller) Gateway(name string) *Gateway {
	for _, g := range c.gws {
		if g.cfg.Name == name {
			return g
		}
	}
	return nil
}

// Run accepts associations until ctx ends.
func (c *Controller) Run(ctx context.Context) error {
	ln, err := listen(c.cfg.Listen, c.cfg.Port, c.cfg.Streams)
	if err != nil {
		return fmt.Errorf("h248: listen: %w", err)
	}
	return c.serve(ctx, ln)
}

func (c *Controller) serve(ctx context.Context, ln listener) error {
	c.lnMu.Lock()
	c.ln = ln
	c.lnMu.Unlock()
	stop := context.AfterFunc(ctx, func() { _ = ln.close() })
	defer stop()
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		cn, err := ln.accept()
		if err != nil {
			if ctx.Err() != nil {
				for _, g := range c.gws {
					g.drop(nil)
				}
				return nil
			}
			c.log.Warn("h248: accept", "error", err)
			select {
			case <-ctx.Done():
			case <-time.After(c.cfg.Timers.Retransmit): // a pause before trying again; any short wait will do
			}
			continue
		}
		g := c.match(cn.remote())
		if g == nil {
			c.event(Event{Kind: EventRejected, Text: fmt.Sprintf("association from %v refused: no gateway has this address", cn.remote())})
			_ = cn.close()
			continue
		}
		a := g.attach(ctx, cn)
		wg.Add(1)
		go func() {
			defer wg.Done()
			g.read(a)
		}()
	}
}

func (c *Controller) match(remote []netip.Addr) *Gateway {
	for _, g := range c.gws {
		for _, a := range remote {
			if slices.ContainsFunc(g.cfg.Addrs, func(b netip.Addr) bool { return b.Unmap() == a.Unmap() }) {
				return g
			}
		}
	}
	return nil
}

// Name is the gateway's configured name.
func (g *Gateway) Name() string { return g.cfg.Name }

func (g *Gateway) attach(ctx context.Context, cn conn) *assoc {
	a := &assoc{conn: cn, closed: make(chan struct{})}
	a.ctx, a.cancel = context.WithCancel(ctx)
	g.drop(nil) // a new association replaces the old one
	g.mu.Lock()
	g.as, g.since = a, time.Now()
	g.mu.Unlock()
	g.c.event(Event{Kind: EventUp, Gateway: g.cfg.Name, Text: fmt.Sprintf("association up from %v", cn.remote())})
	g.startRestoreWait(a)
	return a
}

// drop ends the association a, or the current one when a is nil.
func (g *Gateway) drop(a *assoc) {
	g.mu.Lock()
	if g.as == nil || a != nil && g.as != a {
		g.mu.Unlock()
		return
	}
	a, g.as = g.as, nil
	// Q.1950 §9.2.1: a failed association puts the gateway out of service;
	// it registers again (or reports Disconnected) on the next one.
	g.registered, g.inService = false, false
	if g.tw != nil {
		g.tw.Stop()
		g.tw = nil
	}
	g.mu.Unlock()
	a.cancel()
	close(a.closed)
	_ = a.conn.close()
	g.c.event(Event{Kind: EventDown, Gateway: g.cfg.Name, Text: "association down"})
}

func (g *Gateway) read(a *assoc) {
	defer g.drop(a)
	buf := make([]byte, maxRead)
	for {
		n, stream, err := a.conn.read(buf)
		if err != nil {
			if a.ctx.Err() == nil {
				g.c.log.Info("h248: association read", "gateway", g.cfg.Name, "error", err)
			}
			return
		}
		g.received(a, slices.Clone(buf[:n]), stream)
	}
}

func (g *Gateway) send(a *assoc, b []byte, stream uint16) {
	if err := a.conn.write(b, stream); err != nil {
		g.c.log.Info("h248: send", "gateway", g.cfg.Name, "error", err)
	}
}

// version is the one to write: negotiated (H.248.1 §11.3), else ours.
func (g *Gateway) version() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.negotiated != 0 {
		return g.negotiated
	}
	return g.c.cfg.Version
}

func (g *Gateway) message(t ...*Transaction) []byte { return g.messageV(g.version(), t...) }

func (g *Gateway) messageV(v int, t ...*Transaction) []byte {
	b, err := Encode(&Message{Version: v, MID: g.c.cfg.MID, Transactions: t})
	if err != nil {
		// Only what we built ourselves is encoded here.
		g.c.log.Error("h248: cannot encode our own message", "error", err)
	}
	return b
}

func (g *Gateway) received(a *assoc, b []byte, stream uint16) {
	m, err := Parse(b)
	if err != nil {
		g.Counters.Bad.Add(1)
		g.c.event(Event{Kind: EventError, Gateway: g.cfg.Name, Text: "unreadable message: " + err.Error()})
		// §8.2.2: "If the receiver encounters an error such that is cannot
		// determine a legal transaction, it will return a TransactionReply
		// with a NULL TransactionID and a single Error Descriptor 403"; NULL
		// is 0 (§8.1.1).
		g.send(a, g.message(&Transaction{Kind: Reply, Error: &Error{Code: 403, Text: "Syntax Error in TransactionRequest"}}), stream)
		return
	}
	g.mu.Lock()
	if g.mid != m.MID {
		if g.mid != "" {
			g.c.log.Warn("h248: gateway changed its MID", "gateway", g.cfg.Name, "was", g.mid, "now", m.MID)
		}
		g.mid = m.MID
	}
	g.mu.Unlock()
	if m.Error != nil {
		g.c.event(Event{Kind: EventError, Gateway: g.cfg.Name, Text: fmt.Sprintf("message error %d %s", m.Error.Code, m.Error.Text)})
		return
	}
	g.mu.Lock()
	neg := g.negotiated
	g.mu.Unlock()
	if neg != 0 && m.Version != neg && !registering(m) {
		// H.248.1 §11.3: "Any subsequent messaging that does not conform to the
		// negotiated version shall be rejected with Error Code 406".
		g.Counters.Bad.Add(1)
		for _, t := range m.Transactions {
			if t.Kind == Request {
				g.send(a, g.message(&Transaction{Kind: Reply, ID: t.ID, Error: &Error{Code: 406, Text: "Version Not Supported"}}), stream)
			}
		}
		g.c.event(Event{Kind: EventError, Gateway: g.cfg.Name, Text: fmt.Sprintf("message in version %d, %d was negotiated", m.Version, neg)})
		return
	}
	for _, t := range m.Transactions {
		switch t.Kind {
		case Request:
			g.incoming(a, t, stream)
		case Reply, Pending:
			g.mu.Lock()
			ch := g.out[t.ID]
			g.mu.Unlock()
			if ch == nil {
				// A late or repeated reply, or (Annex D.1.4) "Receipt of a
				// TransactionPending after receipt of a reply shall be ignored."
				continue
			}
			select {
			case ch <- t:
			default:
			}
		case ResponseAck:
			// H.248.4 §6: "the TransactionResponseAck parameter shall not be used."
			g.c.log.Info("h248: TransactionResponseAck over SCTP ignored", "gateway", g.cfg.Name)
		case SegmentReply:
			// TS 29.332 table A.12/2: segmentation not supported.
			g.c.log.Info("h248: segment reply ignored", "gateway", g.cfg.Name)
		}
	}
}

func (g *Gateway) incoming(a *assoc, t *Transaction, stream uint16) {
	g.Counters.Received.Add(1)
	g.mu.Lock()
	if prev, ok := g.answers[t.ID]; ok {
		g.mu.Unlock()
		g.Counters.Repeated.Add(1)
		if prev.reply != nil {
			// Annex D.1.1: a repeated request is not run again; the reply is.
			g.send(a, prev.reply, stream)
		} else {
			// H.248.4 §9: "If an entity receives a repetition of a transaction
			// that is still being executed, a TransactionPending should be sent."
			g.send(a, g.message(&Transaction{Kind: Pending, ID: t.ID}), stream)
		}
		return
	}
	ans := &answer{stream: stream}
	g.answers[t.ID] = ans
	g.mu.Unlock()
	go func() {
		type result struct {
			actions []*Action
			err     *Error
		}
		done := make(chan result, 1)
		version := 0
		if onlyServiceChanges(t) {
			// Registration and service state are handled here.
			acts, err, v := g.serviceChanges(t)
			version = v
			done <- result{acts, err}
		} else {
			go func() {
				acts, err := g.c.cfg.Handler(a.ctx, g, t)
				done <- result{acts, err}
			}()
		}
		tick := time.NewTicker(g.c.cfg.Timers.ReplyPending)
		defer tick.Stop()
		var r result
	wait:
		for {
			select {
			case r = <-done:
				break wait
			case <-tick.C:
				// §8.2.3: still working on it.
				g.send(a, g.message(&Transaction{Kind: Pending, ID: t.ID}), stream)
			case <-a.ctx.Done():
				g.forget(t.ID, 0)
				return
			}
		}
		reply := &Transaction{Kind: Reply, ID: t.ID, Actions: r.actions, Error: r.err}
		if r.err == nil && len(r.actions) == 0 {
			g.c.log.Error("h248: handler gave no actions and no error", "gateway", g.cfg.Name, "transaction", t.ID)
			reply.Error = &Error{Code: 500, Text: "Internal software failure in the MGC"}
		}
		if version == 0 {
			version = g.version()
		}
		b := g.messageV(version, reply)
		g.mu.Lock()
		ans.reply = b
		g.mu.Unlock()
		g.send(a, b, stream)
		g.forget(t.ID, g.c.cfg.Timers.Long)
	}()
}

// forget drops a remembered request after d (Annex D.1.1 LONG-TIMER).
func (g *Gateway) forget(id uint32, d time.Duration) {
	time.AfterFunc(d, func() {
		g.mu.Lock()
		delete(g.answers, id)
		g.mu.Unlock()
	})
}

// Request sends a transaction to the gateway and waits for its reply,
// repeating it per Timers. A reply with a transaction error is returned
// along with that error (an *Error); errors of single actions and commands
// are in the reply.
func (g *Gateway) Request(ctx context.Context, actions []*Action) (*Transaction, error) {
	return g.request(ctx, actions, true)
}

// request sends a transaction; only MGCF Restoration goes to a gateway that
// has not registered (registered false).
func (g *Gateway) request(ctx context.Context, actions []*Action, registered bool) (*Transaction, error) {
	if len(actions) == 0 {
		return nil, errors.New("h248: request without actions")
	}
	id := g.c.nextID()
	b, err := Encode(&Message{Version: g.version(), MID: g.c.cfg.MID,
		Transactions: []*Transaction{{Kind: Request, ID: id, Actions: actions}}})
	if err != nil {
		return nil, err
	}
	ch := make(chan *Transaction, 4)
	g.mu.Lock()
	a := g.as
	if a == nil {
		g.mu.Unlock()
		return nil, ErrNotConnected
	}
	if registered && !g.registered {
		g.mu.Unlock()
		return nil, ErrNotRegistered
	}
	g.out[id] = ch
	g.mu.Unlock()
	defer func() {
		g.mu.Lock()
		delete(g.out, id)
		g.mu.Unlock()
	}()
	g.Counters.Requests.Add(1)
	fail := func(err error) (*Transaction, error) {
		g.Counters.Failed.Add(1)
		return nil, err
	}
	tm := g.c.cfg.Timers
	// Requests go on stream 0: TS 29.332 table A.12/1 NOTE 1, single stream.
	g.send(a, b, 0)
	heard := time.Now()
	wait := tm.Retransmit
	pendings := 0
	timer := time.NewTimer(wait)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return fail(ctx.Err())
		case <-a.closed:
			return fail(ErrDown)
		case t := <-ch:
			heard = time.Now()
			if t.Kind == Pending {
				// §8: "Receipt of Pending should restart the timer."
				if pendings++; pendings > tm.PendingLimit {
					return fail(ErrPendingLimit)
				}
				wait = tm.Pending
				timer.Reset(wait)
				continue
			}
			g.Counters.Replies.Add(1)
			if t.Error != nil {
				return t, t.Error
			}
			return t, nil
		case <-timer.C:
			if time.Since(heard) >= tm.Max {
				return fail(ErrTimeout)
			}
			g.Counters.Retransmits.Add(1)
			g.send(a, b, 0)
			if pendings == 0 {
				wait = tm.RetransmitLong
			}
			timer.Reset(min(wait, tm.Max-time.Since(heard)))
		}
	}
}

// GatewayStatus is a gateway's state for an operator.
type GatewayStatus struct {
	Name      string
	Connected bool
	Since     time.Time
	Remote    []string
	MID       string // as the gateway sent it
	Waiting   int    // our requests without a reply
	// Registered: the gateway registered (or we restored it) on this
	// association; InService: and has not gone out of service since.
	Registered, InService bool
	Version               int // negotiated; 0 before registration
	Profile               string
	RegisteredAt          time.Time
}

// Status returns the gateway's state.
func (g *Gateway) Status() GatewayStatus {
	g.mu.Lock()
	defer g.mu.Unlock()
	s := GatewayStatus{Name: g.cfg.Name, Connected: g.as != nil, MID: g.mid, Waiting: len(g.out),
		Registered: g.registered, InService: g.inService, Version: g.negotiated, Profile: g.profile}
	if g.registered {
		s.RegisteredAt = g.regAt
	}
	if g.as != nil {
		s.Since = g.since
		for _, a := range g.as.conn.remote() {
			s.Remote = append(s.Remote, a.String())
		}
	}
	return s
}
