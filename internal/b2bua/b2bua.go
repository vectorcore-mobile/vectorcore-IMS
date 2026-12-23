// Package b2bua is a SIP back-to-back user agent (RFC 3261 §6 "B2BUA"; RFC
// 7092 describes the kinds). Each call has two legs: the A leg, a UAS
// dialog toward whoever sent the request, and the B leg, a UAC dialog toward
// the next hop. Each leg has its own Call-ID, tags, Via, Contact and CSeq;
// nothing of one leg's routing (Via, Route, Record-Route, Contact, Call-ID)
// reaches the other. Requests and responses are relayed across, and the
// role (Handler) may change each one on the way.
//
// It holds no IMS logic: the role decides where a call goes and what crosses.
//
// What it does: INVITE dialogs (early dialogs, forking on the B side, CANCEL,
// 2xx retransmission and ACK per leg, late offer, reliable provisional
// responses per leg, RFC 3262), requests inside a dialog (re-INVITE, UPDATE,
// PRACK, BYE, INFO, OPTIONS, MESSAGE, SUBSCRIBE, NOTIFY, REFER and unknown
// methods), subscription dialogs made by SUBSCRIBE or REFER (RFC 6665, RFC
// 3515; subscribe.go), dialog IDs in Replaces and Target-Dialog translated
// across (RFC 3891, RFC 4538), requests outside a dialog other than INVITE
// (MESSAGE, OPTIONS...) as one transaction each, digest answers to 401/407 on
// the B leg (RFC 3261 §22.2), and one end path for every way a call ends.
//
// Not yet:
//   - OPEN: RFC 4028 session timers are passed through end to end, not run
//     here: a call whose ends stop refreshing is not ended by us.
//   - OPEN: strict routing (a route set without lr, RFC 3261 §12.2.1.1) is
//     treated as loose routing.
package b2bua

import (
	"log/slog"
	"strings"
	"sync"
	"time"

	"vectorcore-ims/internal/sip"
	"vectorcore-ims/internal/transport"
	"vectorcore-ims/internal/txn"
)

// Layer is what the engine needs of a transaction layer. *txn.Layer
// implements it.
type Layer interface {
	Via(d transport.Dest, branch string) sip.Via
	Send(req *sip.Message, dest transport.Dest, timers txn.Timers, cb txn.Callbacks) (*txn.Client, error)
	FindInvite(cancel *sip.Message) *txn.Server
}

// Side is one SIP interface: its transaction layer and our Contact there.
type Side struct {
	Name  string
	Layer Layer
	// Wire sends an ACK for a 2xx, which is not a transaction (RFC 3261
	// §13.2.2.4, §17.1.1.3).
	Wire    txn.Sender
	Contact string // our SIP URI on this side, without < >
	Timers  txn.Timers
}

// Handler holds the behaviour of the role. Calls come from many goroutines,
// but never two at once for one call.
type Handler interface {
	// Route decides a request outside a dialog (not ACK or CANCEL).
	Route(r *Incoming) Decision
	// Relay may change a message about to be sent on the leg toward: out
	// was built from in. A request may be refused with a code of 300 or
	// more (or of 200, when it ends here), answered on the leg it came
	// from; for a response the result is not used, but see Drop.
	Relay(c *Call, in, out *sip.Message, toward *Leg) int
	// Ended is called once when a call ends, for any reason.
	Ended(c *Call, why string)
}

// Incoming is a request outside a dialog.
type Incoming struct {
	Side *Side
	Src  transport.Source
	Msg  *sip.Message
}

// Decision says what to do with a request outside a dialog.
type Decision struct {
	Reject int // answer with this code (a 2xx too, e.g. OPTIONS to us)
	// Edit may change that answer; nil for none.
	Edit func(out *sip.Message)
	Why  string // for the log
	Side *Side  // where the B leg goes out
	// Targets are tried in order: the next one after a final response
	// TryNext accepts, no response within Target.Wait, or a transport error.
	Targets []Target
	TryNext func(code int) bool
	// Tried is told the outcome of each target: its final code, or 0 for
	// no response or a transport error.
	Tried func(target, code int)
	Data  any // the role's own state, kept as Call.Data
	// Hold, when set, answers an INVITE here first (hold.go).
	Hold *Hold
	// OneDialog: the A leg keeps one dialog when the B leg's INVITE forks,
	// for a side that takes no forking.
	OneDialog bool
}

// Target is one next hop.
type Target struct {
	RequestURI string           // "" keeps the received one
	Route      []string         // Route header values of the new request
	Dests      []transport.Dest // addresses tried in turn
	Wait       time.Duration    // no response at all by then: given up; 0 for none
	Auth       *Credentials     // answers a 401 or 407 from this target, once
}

// Credentials answer digest challenges (RFC 3261 §22.2).
type Credentials struct{ User, Password string }

// Config configures an Engine. Every field is required.
type Config struct {
	// Resolve finds where a request inside a dialog goes: the first Route
	// entry or the remote target (RFC 3261 §12.2.1.1, RFC 3263).
	Resolve func(side *Side, u sip.URI) []transport.Dest
}

// Engine is the B2BUA. It implements txn.Core through Core.
type Engine struct {
	cfg Config
	h   Handler
	log *slog.Logger

	mu      sync.Mutex
	calls   map[string]*Call // by dialog key of each leg, see legKey
	all     map[*Call]struct{}
	dialogs map[dialogKey]dialogRef // each confirmed or early pair, by either leg (subscribe.go)
}

// New creates an engine.
func New(cfg Config, h Handler, log *slog.Logger) *Engine {
	return &Engine{cfg: cfg, h: h, log: log, calls: map[string]*Call{}, all: map[*Call]struct{}{}, dialogs: map[dialogKey]dialogRef{}}
}

// Core returns the txn.Core for one side's transaction layer.
func (e *Engine) Core(s *Side) txn.Core { return core{e, s} }

type core struct {
	e *Engine
	s *Side
}

func (c core) Request(tx *txn.Server) { c.e.request(c.s, tx) }
func (c core) ACK(src transport.Source, m *sip.Message) {
	if call := c.e.find(c.s, m); call != nil {
		call.post(func() { call.ack(c.s, m) })
	}
}

// Close ends every call here, without signalling, and waits until each has
// run its end path: for a program that is stopping.
func (e *Engine) Close() {
	for _, c := range e.Calls() {
		c.post(func() { c.end("shutdown") })
		<-c.done
	}
}

// Calls returns the calls in progress.
func (e *Engine) Calls() []*Call {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]*Call, 0, len(e.all))
	for c := range e.all {
		out = append(out, c)
	}
	return out
}

// legKey names a dialog as seen from one side: our Call-ID and tags differ
// per leg. A leg's Call-ID came from the other party, so its remote tag is
// part of the key; a B leg's Call-ID is ours and unique.
func legKey(s *Side, callID, remoteTag string) string {
	return s.Name + "|" + callID + "|" + remoteTag
}

func (e *Engine) index(key string, c *Call) {
	e.mu.Lock()
	e.calls[key] = c
	e.mu.Unlock()
}

// find returns the call a request inside a dialog (or an ACK) belongs to.
func (e *Engine) find(s *Side, m *sip.Message) *Call {
	from, _ := sip.ParseNameAddr(m.Get("From"))
	id := m.Get("Call-ID")
	e.mu.Lock()
	defer e.mu.Unlock()
	if c := e.calls[legKey(s, id, from.Tag())]; c != nil {
		return c
	}
	return e.calls[legKey(s, id, "")]
}

func (e *Engine) forget(c *Call) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for k, v := range e.calls {
		if v == c {
			delete(e.calls, k)
		}
	}
	for k, v := range e.dialogs {
		if v.c == c {
			delete(e.dialogs, k)
		}
	}
	delete(e.all, c)
}

func (e *Engine) request(s *Side, tx *txn.Server) {
	m := tx.Req
	if m.Method == "CANCEL" {
		e.cancel(s, tx)
		return
	}
	to, _ := sip.ParseNameAddr(m.Get("To"))
	if to.Tag() != "" {
		c := e.find(s, m)
		if c == nil {
			tx.Reply(481) // RFC 3261 §12.2.2
			return
		}
		c.post(func() { c.inDialog(s, tx) })
		return
	}
	if mf := m.Get("Max-Forwards"); mf == "0" && m.Method != "OPTIONS" {
		tx.Reply(483) // RFC 3261 §16.3 item 2, as a UAS in front of a hop
		return
	}
	d := e.h.Route(&Incoming{Side: s, Src: tx.Src, Msg: m})
	if d.Reject != 0 {
		out := sip.NewResponse(m, d.Reject, tx.Tag)
		if d.Edit != nil {
			d.Edit(out)
		}
		tx.Respond(out)
		return
	}
	if d.Side == nil || len(d.Targets) == 0 {
		tx.Reply(500)
		return
	}
	c := e.newCall(s, tx, d)
	switch m.Method {
	case "INVITE":
		c.post(c.start)
	case "SUBSCRIBE", "REFER":
		c.post(c.subscribe)
	default:
		c.post(c.standalone)
	}
}

// cancel is RFC 3261 §9.2: 200 to the CANCEL, then 487 to the INVITE once
// the B leg is cancelled.
func (e *Engine) cancel(s *Side, tx *txn.Server) {
	inv := s.Layer.FindInvite(tx.Req)
	if inv == nil {
		tx.Reply(481)
		return
	}
	tx.Reply(200)
	// Mark first, then look: a call made in between sees the mark (start).
	inv.CancelEarly()
	c := e.find(s, inv.Req)
	if c == nil {
		return
	}
	c.post(func() {
		if inv == c.tx {
			c.cancelled(tx.Req)
		} else {
			c.cancelledReinvite(inv)
		}
	})
}

// Leg is one side of a call: a dialog, or the parts of one known so far.
type Leg struct {
	Side        *Side
	CallID      string
	LocalTag    string
	RemoteTag   string
	LocalURI    string // name-addr without tag: our From (B) or To (A)
	RemoteURI   string
	localSeq    uint32
	remoteSeq   uint32
	remoteAt    uint64   // when the request with remoteSeq came (txn.Server.Arrival)
	target      string   // remote target (Contact URI)
	routeSet    []string // Route values, in the order they are sent
	isA         bool
	reliableOut map[uint32]rseqMap // A leg: our RSeq → the B leg's
	nextRSeq    uint32
}

// IsA reports whether l is the A leg: toward whoever sent the first request.
func (l *Leg) IsA() bool { return l.isA }

type rseqMap struct {
	rseq, cseq uint32
	pair       *pair
}

// pair joins an A dialog and a B dialog. Forking on the B side gives
// several early pairs; one is confirmed.
type pair struct {
	a, b  *Leg
	bRSeq uint32 // the last RSeq of a reliable 1xx from the B side
}

// Call is one B2BUA call: the A leg's request and everything since.
type Call struct {
	e    *Engine
	ev   chan func()
	done chan struct{}

	// Data is the role's state (Decision.Data).
	Data any

	id        string
	mu        sync.Mutex // for the fields read by Info
	started   time.Time
	answered  time.Time
	aSide     *Side
	bSide     *Side
	aFrom     string
	aTo       string
	aCallID   string
	confirmed *pair

	// The rest is used only from the call's goroutine.
	tx          *txn.Server // the A leg's INVITE (or other first request)
	d           Decision
	next        int // target index
	dest        int // address index within the target
	client      *txn.Client
	heard       bool // a provisional came from the current hop
	waitT       *time.Timer
	cancelT     *time.Timer // gives a cancelled INVITE up (sendCancel)
	authDone    bool        // credentials were sent for the current target
	bInvite     *sip.Message
	pairs       []*pair
	cancel      bool         // the A leg cancelled
	final       bool         // a final response went to the A leg
	bLeg        *Leg         // the B leg before any response: identity only
	sentReq     *sip.Message // the B leg's request as last sent
	anyResponse bool         // the current hop sent something
	cancelSent  bool
	cancelBy    *sip.Message // the A leg's CANCEL or BYE
	held        *Leg         // the A leg's dialog made here (hold.go)
	holding     bool         // the B leg's INVITE waits
	reliable    map[uint32]*retransmitter
	last        *sip.Message          // the last final response a target gave, passed on if none is left
	acks        map[*Leg]*ackWait     // 2xx to an INVITE sent on a leg, waiting for its ACK
	sentAck     map[*Leg][]byte       // our ACK for the other side's 2xx, resent on a repeated 2xx
	inviting    map[*pair]bool        // an INVITE is open inside the dialog
	pendings    map[*pending]struct{} // requests inside a dialog being relayed
	ackedA      bool
	ended       bool
	why         string               // why it was released, while its INVITE is still open
	sub         bool                 // made by SUBSCRIBE or REFER: ends with its subscriptions (subscribe.go)
	usages      map[string]time.Time // subscriptions of a sub call by eventKey, and when each expires
	expT        *time.Timer
}

// Info is a snapshot for the API.
type Info struct {
	ID                string // made here, unique among the calls
	Started, Answered time.Time
	ASide, BSide      string
	From, To, CallID  string // as on the A leg
	Confirmed         bool
}

// Info returns a snapshot of the call.
func (c *Call) Info() Info {
	c.mu.Lock()
	defer c.mu.Unlock()
	i := Info{ID: c.id, Started: c.started, Answered: c.answered, From: c.aFrom, To: c.aTo, CallID: c.aCallID, Confirmed: c.confirmed != nil}
	if c.aSide != nil {
		i.ASide = c.aSide.Name
	}
	if c.bSide != nil {
		i.BSide = c.bSide.Name
	}
	return i
}

// Release ends the call from here: BYE on both legs once answered, a
// CANCEL and 480 before (RFC 3261 §15). The role's Ended follows, before the
// answer only once the B leg's INVITE is over.
func (c *Call) Release(why string) { c.post(func() { c.release(why) }) }

func (e *Engine) newCall(s *Side, tx *txn.Server, d Decision) *Call {
	m := tx.Req
	from, _ := sip.ParseNameAddr(m.Get("From"))
	c := &Call{e: e, id: sip.NewTag(), ev: make(chan func(), 64), done: make(chan struct{}), Data: d.Data, started: time.Now(),
		aSide: s, bSide: d.Side, aFrom: m.Get("From"), aTo: m.Get("To"), aCallID: m.Get("Call-ID"),
		tx: tx, d: d, reliable: map[uint32]*retransmitter{}, acks: map[*Leg]*ackWait{}, sentAck: map[*Leg][]byte{},
		inviting: map[*pair]bool{}, pendings: map[*pending]struct{}{}}
	e.mu.Lock()
	e.calls[legKey(s, m.Get("Call-ID"), from.Tag())] = c
	e.all[c] = struct{}{}
	e.mu.Unlock()
	go c.run()
	return c
}

func (c *Call) run() {
	for {
		select {
		case f := <-c.ev:
			f()
			if c.ended {
				close(c.done)
				c.e.forget(c)
				return
			}
		case <-c.done:
			return
		}
	}
}

// post queues work for the call's goroutine; after the call ended it is
// dropped.
func (c *Call) post(f func()) {
	select {
	case c.ev <- f:
	case <-c.done:
	}
}

// after runs f on the call's goroutine after d.
func (c *Call) after(d time.Duration, f func()) *time.Timer {
	return time.AfterFunc(d, func() { c.post(f) })
}

// end runs the end path once: timers stopped, the role told.
func (c *Call) end(why string) {
	if c.ended {
		return
	}
	c.ended = true
	if c.why != "" {
		why = c.why
	}
	if c.waitT != nil {
		c.waitT.Stop()
	}
	if c.cancelT != nil {
		c.cancelT.Stop()
	}
	if c.expT != nil {
		c.expT.Stop()
	}
	for _, a := range c.acks {
		a.stop()
	}
	for pd := range c.pendings {
		if pd.tx.Req.Method == "INVITE" {
			pd.tx.Reply(487)
		} else {
			pd.tx.Reply(481)
		}
		if pd.client != nil && !pd.answerd {
			pd.client.Destroy()
		}
	}
	for _, r := range c.reliable {
		r.stop()
	}
	c.e.h.Ended(c, why)
}

// ownHeaders are built per leg, never copied from the other one.
var ownHeaders = map[string]bool{"via": true, "route": true, "record-route": true, "contact": true, "call-id": true,
	"cseq": true, "from": true, "to": true, "max-forwards": true, "content-length": true, "rseq": true, "rack": true,
	"authorization": true, "proxy-authorization": true, "www-authenticate": true, "proxy-authenticate": true,
	"path": true, "service-route": true, "l": true, "i": true, "f": true, "t": true, "v": true, "m": true}

// copyHeaders adds the header fields of in that are not ours to out, and
// the body.
func copyHeaders(in, out *sip.Message) {
	for _, h := range in.Headers {
		if !ownHeaders[strings.ToLower(h.Name)] {
			out.Headers = append(out.Headers, h)
		}
	}
	out.Body = append([]byte(nil), in.Body...)
}

// remote is the Contact URI of a message, or "".
func remote(m *sip.Message) string {
	n, err := sip.ParseNameAddr(m.Get("Contact"))
	if err != nil {
		return ""
	}
	return n.URI
}

// withoutTag is a From or To value without its tag.
func withoutTag(v string) string {
	n, err := sip.ParseNameAddr(v)
	if err != nil {
		return v
	}
	n.Params.Del("tag")
	return n.String()
}

func withTag(v, tag string) string {
	if tag == "" {
		return v
	}
	return v + ";tag=" + tag
}

func maxForwards(m *sip.Message) string {
	n := 70
	if v := m.Get("Max-Forwards"); v != "" {
		if x, err := atoi(v); err == nil && x > 0 {
			n = x - 1
		}
	}
	return itoa(n)
}
