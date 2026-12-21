package mgcf

import (
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"log/slog"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"vectorcore-ims/internal/h248"
	"vectorcore-ims/internal/isup"
	"vectorcore-ims/internal/sdp"
	"vectorcore-ims/internal/sip"
	"vectorcore-ims/internal/transport"
	"vectorcore-ims/internal/txn"
)

// SS7 makes calls over ISUP circuits: the signalling over M3UA (Signalling),
// the speech through a media gateway (Media). TS 29.163 §9.2.2.3 (from the
// IMS) and §9.2.3.3 (from the CS network) give what the MGCF asks of the
// gateway; TS 29.332 §A.17.2 and §A.17.3 give the H.248.
//
// How it is built: each trunk over circuits is a SIP-I trunk (TS 29.235,
// Q.1912.5 profile C) that lives inside this program, reached in memory over
// an address of the discard-only prefix 100::/64 (RFC 6666), so nothing for
// it can leave over the network. The SIP side of the MGCF (mgcf.go) treats it
// as any SIP-I trunk: it maps the IMS side to ISUP by TS 29.163 and puts the
// ISUP in SIP-I bodies. This file is the far end of that trunk: it sends that
// ISUP on the circuit, turns the ISUP it receives into SIP-I (Q.1912.5 §6),
// and drives the media gateway. The SIP-I in between never leaves.
//
// OPEN, not built:
//   - continuity checks (TS 29.163 §9.2.2.3.6, §9.2.3.3.8): an IAM that asks
//     for one is answered as if none was asked; we never ask;
//   - ISUP messages without a SIP-I mapping (SUS, RES, INR, ...): logged;
//   - termination heartbeat and Bearer Released events (TS 29.332
//     §A.17.3.4, §A.17.2): not asked for, so hanging contexts are not found;
//   - ringing tone toward the CS side is played on 180 (TS 29.163
//     §9.2.3.3.5) unless early media is authorised; other tones are not.
type SS7 struct {
	sig     *Signalling
	med     *Media
	groups  map[string]GroupMedia
	codecs  []mgwCodec
	variant isup.Variant
	timers  txn.Timers
	log     *slog.Logger

	deliver transport.Handler // the outside SIP side, where the trunk's SIP-I goes
	outAddr netip.AddrPort    // that side's address
	gateway func(name string) mediaGateway

	qmu    sync.RWMutex
	closed bool

	trunks  map[netip.Addr]*ss7Trunk
	byGroup map[string]*ss7Trunk

	mu    sync.Mutex
	byCIC map[cicKey]*ss7Call
	byID  map[string]*ss7Call // by Call-ID

	Counters SS7Counters
}

// SS7Counters count calls over circuits.
type SS7Counters struct {
	In, Out  atomic.Uint64 // calls started from the CS network, from the IMS
	Answered atomic.Uint64
	Active   atomic.Int64
	Failed   atomic.Uint64 // ended by a media gateway or circuit problem
}

// mediaGateway is what a call needs of an H.248 gateway (*h248.Gateway).
type mediaGateway interface {
	Name() string
	Request(ctx context.Context, actions []*h248.Action) (*h248.Transaction, error)
}

type cicKey struct {
	dpc uint32
	cic uint16
}

// ss7Prefix is RFC 6666's discard-only prefix: the trunks' addresses.
var ss7Prefix = netip.MustParsePrefix("100::/64")

// ss7Port is the port in their URIs (RFC 3261 §19.1.2 default; never dialled).
const ss7Port = 5060

// ss7Address is the address of the trunk over a circuit group: from the
// group's name, so that it stays when trunks are added or reordered.
func ss7Address(group string) netip.AddrPort {
	h := fnv.New64a()
	h.Write([]byte(group))
	v := h.Sum64()
	var a [16]byte
	a[0] = 0x01
	for i := range 8 {
		a[15-i] = byte(v >> (8 * i))
	}
	return netip.AddrPortFrom(netip.AddrFrom16(a), ss7Port)
}

func ss7URI(a netip.AddrPort) string {
	return "sip:[" + a.Addr().String() + "]:" + strconv.Itoa(int(a.Port())) + ";transport=tcp"
}

// ss7Queue is the messages waiting on one direction of a trunk.
const ss7Queue = 1024

var errNoTrunk = errors.New("mgcf: no trunk over circuits at this address")

// ss7Trunk is one trunk over circuits: the SIP-I endpoint (its own
// transaction layer) and its circuit group.
type ss7Trunk struct {
	s        *SS7
	name     string
	group    string
	addr     netip.AddrPort
	layer    *txn.Layer
	toPeer   chan []byte // from the MGCF's outside side
	toEngine chan []byte // to it
}

// NewSS7 makes the calls over circuits of the trunks that have them. It is
// nil when there are none.
func NewSS7(cfg *Config, sig *Signalling, med *Media, timers txn.Timers, log *slog.Logger) (*SS7, error) {
	groups, err := cfg.CircuitMedia()
	if err != nil {
		return nil, err
	}
	var trunks []TrunkConfig
	for _, t := range cfg.Trunks {
		if t.Circuits != "" {
			trunks = append(trunks, t)
		}
	}
	if len(trunks) == 0 {
		return nil, nil
	}
	if sig == nil || med == nil {
		return nil, errors.New("trunks over circuits need sigtran and megaco")
	}
	codecs, err := mgwCodecs(cfg.MEGACO.Codecs)
	if err != nil {
		return nil, fmt.Errorf("megaco.codecs: %w", err)
	}
	s := &SS7{sig: sig, med: med, groups: groups, codecs: codecs, variant: sig.Circuits().Variant(), timers: timers,
		log: log.With("part", "ss7"), trunks: map[netip.Addr]*ss7Trunk{}, byGroup: map[string]*ss7Trunk{},
		byCIC: map[cicKey]*ss7Call{}, byID: map[string]*ss7Call{}}
	s.gateway = func(name string) mediaGateway {
		if g := med.Controller().Gateway(name); g != nil {
			return g
		}
		return nil
	}
	for _, tc := range trunks {
		t := &ss7Trunk{s: s, name: tc.Name, group: tc.Circuits, addr: ss7Address(tc.Circuits),
			toPeer: make(chan []byte, ss7Queue), toEngine: make(chan []byte, ss7Queue)}
		t.layer, err = txn.New(txn.Config{SentBy: t.addr, MaxTransactions: 10000,
			ServerTimers: func(transport.Source) txn.Timers { return timers }}, t, t, s.log.With("trunk", tc.Name))
		if err != nil {
			return nil, err
		}
		s.trunks[t.addr.Addr()] = t
		s.byGroup[t.group] = t
	}
	onCall, onGateway := s.message, s.gatewayEvent
	sig.calls.Store(&onCall)
	med.calls.Store(&onGateway)
	return s, nil
}

// Attach connects the trunks to the outside SIP side: its handler (which
// passes messages to its transaction layer) and its address. Call it before
// that side starts.
func (s *SS7) Attach(outside transport.Handler, addr netip.AddrPort) {
	s.deliver, s.outAddr = outside, addr
	for _, t := range s.trunks {
		go t.run(t.toPeer, func(m *sip.Message) {
			t.layer.HandleSIP(transport.Source{Network: "tcp", Remote: s.outAddr, Local: t.addr}, m)
		})
		go t.run(t.toEngine, func(m *sip.Message) {
			s.deliver.HandleSIP(transport.Source{Network: "tcp", Remote: t.addr, Local: s.outAddr}, m)
		})
	}
}

// Sender wraps the outside side's transport: what goes to a trunk over
// circuits stays here, and nothing goes to the rest of 100::/64.
func (s *SS7) Sender(next txn.Sender) txn.Sender { return ss7Sender{s, next} }

type ss7Sender struct {
	s    *SS7
	next txn.Sender
}

func (x ss7Sender) Send(d transport.Dest, data []byte, fail func(error)) {
	a := d.Addr.Addr().Unmap()
	if t := x.s.trunks[a]; t != nil {
		t.queue(t.toPeer, data, fail)
		return
	}
	if ss7Prefix.Contains(a) {
		if fail != nil {
			go fail(errNoTrunk)
		}
		return
	}
	x.next.Send(d, data, fail)
}

// Send implements txn.Sender for the trunk's own layer: all of it goes to
// the MGCF's outside side.
func (t *ss7Trunk) Send(_ transport.Dest, data []byte, fail func(error)) {
	t.queue(t.toEngine, data, fail)
}

func (t *ss7Trunk) queue(q chan []byte, data []byte, fail func(error)) {
	t.s.qmu.RLock()
	defer t.s.qmu.RUnlock()
	if t.s.closed {
		if fail != nil {
			go fail(transport.ErrClosed)
		}
		return
	}
	select {
	case q <- append([]byte(nil), data...):
	default:
		if fail != nil {
			go fail(transport.ErrQueueFull)
		}
	}
}

// Close stops the trunks' queues. Calls still up are not released.
func (s *SS7) Close() {
	s.qmu.Lock()
	defer s.qmu.Unlock()
	if s.closed {
		return
	}
	s.closed = true
	for _, t := range s.trunks {
		close(t.toPeer)
		close(t.toEngine)
	}
	s.mu.Lock()
	calls := map[*ss7Call]bool{}
	for _, c := range s.byID {
		calls[c] = true
	}
	for _, c := range s.byCIC {
		calls[c] = true
	}
	s.mu.Unlock()
	for c := range calls {
		c.stop()
	}
}

// run passes one direction's messages in order.
func (t *ss7Trunk) run(q chan []byte, to func(*sip.Message)) {
	for b := range q {
		m, err := sip.ParseDatagram(b)
		if err != nil {
			t.s.log.Error("ss7: own SIP-I message not read", "trunk", t.name, "err", err)
			continue
		}
		to(m)
	}
}

// --- calls ---

// ss7Call is one call over a circuit. Its events run one at a time on its
// own goroutine, as b2bua calls do.
type ss7Call struct {
	s   *SS7
	t   *ss7Trunk
	out bool // from the IMS to the CS network: we answer the INVITE
	log *slog.Logger

	qmu    sync.Mutex
	queue  []func()
	wake   chan struct{}
	closed bool

	// circuit and media
	dpc  uint32
	cic  uint16
	gw   mediaGateway
	term string // TDM termination
	ctx  h248.ContextID
	eph  string // the termination toward the IMS
	ring bool   // ringing tone on

	local         []byte // our side's SDP as the gateway gave it (H.248 form)
	offer         []byte // out: the SIP offer, whose m-lines the answer keeps
	at            int    // its audio stream
	sess, version int

	// SIP dialog with the MGCF
	inv       *txn.Server  // out: its INVITE
	req       *sip.Message // in: our INVITE
	cancelled bool         // in: CANCEL sent
	callID    string
	from, to  string // our From and To in requests, with tags
	target    string
	route     []string
	seq       uint32
	final     bool // final response sent or received
	answered  bool
	acm       bool // in: an ACM (or CON) went to the CS network
	iamSent   bool
	ended     bool
}

func (s *SS7) newCall(t *ss7Trunk, out bool) *ss7Call {
	c := &ss7Call{s: s, t: t, out: out, wake: make(chan struct{}, 1), sess: int(time.Now().Unix()), version: 1, ctx: h248.NullContext}
	c.log = s.log.With("trunk", t.name)
	s.Counters.Active.Add(1)
	go c.run()
	return c
}

func (c *ss7Call) run() {
	for range c.wake {
		for {
			c.qmu.Lock()
			if len(c.queue) == 0 {
				c.qmu.Unlock()
				break
			}
			f := c.queue[0]
			c.queue = c.queue[1:]
			c.qmu.Unlock()
			f()
			if c.ended {
				c.stop() // later events are dropped: the call is gone
				return
			}
		}
	}
}

// stop ends the call's goroutine; what is queued is dropped.
func (c *ss7Call) stop() {
	c.qmu.Lock()
	defer c.qmu.Unlock()
	if !c.closed {
		c.closed, c.queue = true, nil
		close(c.wake)
	}
}

func (c *ss7Call) post(f func()) {
	c.qmu.Lock()
	if c.closed {
		c.qmu.Unlock()
		return
	}
	c.queue = append(c.queue, f)
	select {
	case c.wake <- struct{}{}:
	default:
	}
	c.qmu.Unlock()
}

func (s *SS7) index(c *ss7Call) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if c.callID != "" {
		s.byID[c.callID] = c
	}
	if c.cic != 0 || c.dpc != 0 {
		s.byCIC[cicKey{c.dpc, c.cic}] = c
	}
}

func (s *SS7) find(callID string) *ss7Call {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.byID[callID]
}

func (s *SS7) onCircuit(dpc uint32, cic uint16) *ss7Call {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.byCIC[cicKey{dpc, cic}]
}

// end forgets the call. Its circuit and media are released by the caller.
func (c *ss7Call) end(why string) {
	if c.ended {
		return
	}
	c.ended = true
	c.s.Counters.Active.Add(-1)
	c.s.mu.Lock()
	if c.s.byID[c.callID] == c {
		delete(c.s.byID, c.callID)
	}
	if k := (cicKey{c.dpc, c.cic}); c.s.byCIC[k] == c {
		delete(c.s.byCIC, k)
	}
	c.s.mu.Unlock()
	c.log.Info("ss7: call ended", "cic", c.cic, "why", why)
}

// h248Wait bounds one request to the gateway; the controller's own T-MAX
// ends it first (H.248.1 Annex D.1.4).
func (c *ss7Call) request(actions ...*h248.Action) (*h248.Action, error) {
	tr, err := c.gw.Request(context.Background(), actions)
	if err != nil {
		return nil, err
	}
	return h248.OneAction(tr)
}

// reserve is TS 29.332 §A.17.3.2 Reserve TDM Circuit and §A.17.2.2 (or
// §A.17.2.4 with remote) Reserve IMS Connection Point in one new context.
// Through-connection (TS 29.163 §9.2.2.3.5, §9.2.3.3.7): the TDM termination
// both ways at once, the IMS one backward only: toward the IMS (SendOnly)
// when the call comes from it, from it (ReceiveOnly) when it goes there.
func (c *ss7Call) reserve(remote []byte) error {
	gm := c.s.groups[c.t.group]
	c.gw = c.s.gateway(gm.Gateway)
	c.term = gm.Terms[c.cic]
	if c.gw == nil || c.term == "" {
		return errors.New("no media gateway or termination for the circuit")
	}
	local, err := c.localOffer()
	if err != nil {
		return err
	}
	mode := h248.RecvonlyToken
	if c.out {
		mode = h248.SendonlyToken
	}
	sr := h248.SendrecvToken
	a, err := c.request(&h248.Action{Context: h248.Choose, Commands: []*h248.Command{
		h248.AddCommand(c.term, h248.MediaDescriptor(h248.Stream{Mode: &sr})),
		h248.AddCommand("$", h248.MediaDescriptor(h248.Stream{Mode: &mode, Local: local, Remote: remote})),
	}})
	if err != nil {
		return err
	}
	if len(a.Commands) != 2 || len(a.Commands[1].Terms) != 1 || a.Context == h248.NullContext || a.Context >= h248.Choose {
		return errors.New("gateway reply without the context or the termination")
	}
	c.ctx, c.eph, c.local = a.Context, a.Commands[1].Terms[0], a.Commands[1].Local()
	if c.local == nil || strings.Contains(string(c.local), "$") {
		c.subtract()
		return errors.New("gateway reply without its address and port")
	}
	return nil
}

// configure is TS 29.332 §A.17.2.3 Configure IMS Resources, with Change IMS
// Through-Connection when mode is set.
func (c *ss7Call) configure(remote []byte, mode *h248.Token) error {
	if remote == nil && mode == nil {
		return nil
	}
	a, err := c.request(&h248.Action{Context: c.ctx, Commands: []*h248.Command{
		h248.ModifyCommand(c.eph, h248.MediaDescriptor(h248.Stream{Mode: mode, Remote: remote}))}})
	if err == nil && len(a.Commands) == 1 {
		if l := a.Commands[0].Local(); l != nil {
			c.local = l
		}
	}
	return err
}

// tone starts (cg/rt, TS 29.332 table A.14.11/1) or stops the ringing tone
// on the TDM termination: Send TDM Tone, Stop TDM Tone (TS 29.163
// §9.2.3.3.5, §9.2.3.3.6).
func (c *ss7Call) tone(on bool) {
	if c.ring == on {
		return
	}
	var sig *h248.Node
	if on {
		sig = h248.SignalsDescriptor("cg/rt")
	} else {
		sig = h248.SignalsDescriptor()
	}
	if _, err := c.request(&h248.Action{Context: c.ctx, Commands: []*h248.Command{h248.ModifyCommand(c.term, sig)}}); err != nil {
		c.log.Warn("ss7: ringing tone not changed", "on", on, "err", err)
		return
	}
	c.ring = on
}

// subtract is Release TDM Termination and Release IMS Termination (TS
// 29.332 §A.17.3.3, §A.17.2): the whole context goes.
func (c *ss7Call) subtract() {
	if c.ctx == h248.NullContext || c.gw == nil {
		return
	}
	ctx := c.ctx
	c.ctx = h248.NullContext
	if _, err := c.request(&h248.Action{Context: ctx, Commands: []*h248.Command{h248.SubtractCommand("*")}}); err != nil {
		c.log.Warn("ss7: context not released at the gateway", "context", ctx, "err", err)
	}
}

// releaseCS releases the circuit ourselves: REL, then the gateway once the
// RLC is in (TS 29.163 §9.2.6.2.1); the circuit manager repeats the REL (T1)
// and resets the circuit after T5. The context goes now: nothing is
// connected through it once the REL is sent.
func (c *ss7Call) releaseCS(m *isup.Message) {
	if c.iamSent || !c.out {
		c.s.sig.Circuits().Release(c.dpc, c.cic, m)
	} else {
		c.s.sig.Circuits().Free(c.dpc, c.cic) // nothing was sent on it
	}
	c.subtract()
}

// relFrom is the REL for what the MGCF sent us (a BYE, CANCEL or error
// response): its SIP-I REL, else TS 29.163 §7.2.3.1.7 table 8 and 8a.
func (c *ss7Call) relFrom(m *sip.Message, code int) *isup.Message {
	if b, err := split(m); err == nil && b.isup != nil {
		if r, err := isup.Decode(c.s.variant, b.isup); err == nil && r.Type == isup.REL {
			return r
		}
	}
	if v, ok := reasonCause(m); ok {
		return rel(v)
	}
	if code >= 300 {
		return rel(causeOf(code))
	}
	return rel(causeNormal)
}

func (c *ss7Call) encode(m *isup.Message) []byte {
	b, err := isup.Encode(c.s.variant, m)
	if err != nil {
		c.log.Error("ss7: ISUP message not made", "type", m.Type, "err", err)
		return nil
	}
	return b
}

// --- from the IMS to the CS network: we answer the MGCF's INVITE ---

// Request implements txn.Core for the trunk's layer.
func (t *ss7Trunk) Request(tx *txn.Server) {
	m := tx.Req
	if m.Method == "INVITE" && tagOf(m.Get("To")) == "" {
		t.s.outgoing(t, tx)
		return
	}
	c := t.s.find(m.Get("Call-ID"))
	if c == nil {
		tx.Reply(481) // RFC 3261 §12.2.2
		return
	}
	c.post(func() { c.inDialog(tx) })
}

// ACK implements txn.Core: an ACK for our 2xx (or late answer in it).
func (t *ss7Trunk) ACK(_ transport.Source, m *sip.Message) {
	if c := t.s.find(m.Get("Call-ID")); c != nil {
		c.post(func() {
			if b, err := split(m); err == nil && b.sdp != nil {
				c.remoteSDP(b.sdp, nil)
			}
		})
	}
}

func (s *SS7) outgoing(t *ss7Trunk, tx *txn.Server) {
	s.Counters.Out.Add(1)
	c := s.newCall(t, true)
	c.inv, c.callID = tx, tx.Req.Get("Call-ID")
	c.from = withTag(tx.Req.Get("To"), tx.Tag)
	c.to = tx.Req.Get("From")
	c.target = stripAngle(tx.Req.Get("Contact"))
	c.route, _ = tx.Req.List("Record-Route") // RFC 3261 §12.1.1: in order
	s.index(c)
	c.post(c.startOut)
}

func (c *ss7Call) startOut() {
	m := c.inv.Req
	b, err := split(m)
	var iam *isup.Message
	if err == nil && b.isup != nil {
		iam, err = isup.Decode(c.s.variant, b.isup)
	}
	if err != nil || iam == nil || iam.Type != isup.IAM {
		c.log.Error("ss7: INVITE from the MGCF without its IAM", "err", err)
		c.fail(500, causeInterworking)
		return
	}
	list, code, _ := offered(b.sdp)
	if code != 0 {
		c.fail(code, causeOf(code))
		return
	}
	c.offer, c.at = b.sdp, audio(list)
	dpc, cic, ok := c.s.sig.Circuits().SeizeIn(c.t.group)
	if !ok {
		c.fail(503, 34) // Q.850 34: no circuit/channel available
		return
	}
	c.dpc, c.cic = dpc, cic
	c.s.index(c)
	c.log = c.log.With("cic", cic)
	remote, err := c.remoteOf(b.sdp)
	if err == nil {
		err = c.reserve(remote)
	}
	if err != nil {
		c.s.sig.Circuits().Free(dpc, cic)
		if errors.Is(err, errNoCodec) {
			c.fail(488, causeOf(488))
			return
		}
		c.log.Warn("ss7: media gateway refused the call", "err", err)
		c.s.Counters.Failed.Add(1)
		c.fail(503, 41) // Q.850 §2.2.7.3 41: temporary failure, not likely to last
		return
	}
	c.s.sig.Circuits().Send(dpc, cic, iam)
	c.iamSent = true
}

// fail answers the MGCF's INVITE with an error and a REL (TS 29.235 §7.3.9.3
// style: the SIP-I side carries the cause).
func (c *ss7Call) fail(code int, cause uint8) {
	if !c.final {
		r := sip.NewResponse(c.inv.Req, code, c.inv.Tag)
		setReason(r, cause)
		join(r, nil, c.encode(rel(cause)), c.s.variant)
		c.final = true
		c.inv.Respond(r)
	}
	c.end(fmt.Sprintf("failed: %d", code))
}

// fromCS handles a call message from the circuit.
func (c *ss7Call) fromCS(m *isup.Message) {
	switch m.Type {
	case isup.ACM, isup.CPG:
		if c.out {
			c.backward(m)
		}
	case isup.ANM, isup.CON:
		if c.out {
			c.answer(m)
		}
	case isup.REL:
		c.relCS(m)
	case isup.RSC, isup.UCIC:
		// TS 29.163 §7.2.3.1.9, §7.2.3.2.15: the reset (or a circuit the far
		// end does not have) ends the call; the circuit manager has made the
		// circuit idle and answered. OPEN: the cause of "the REL message
		// generated by the ISUP procedures" is not named; 41 (temporary
		// failure, Q.850 §2.2.7.3) is used.
		c.s.Counters.Failed.Add(1)
		c.toIMSEnd(rel(41), 480)
		c.subtract()
		c.end("circuit reset")
	default:
		c.log.Info("ss7: ISUP message not interworked", "type", m.Type.String())
	}
}

// backward is Q.1912.5 §6.5 and §6.6 for profile C: ACM to 180 (subscriber
// free) or 183 (table 6-30), CPG to 180 (alerting) or 183 (progress, in-band
// information; table 6-35); the message rides in it.
func (c *ss7Call) backward(m *isup.Message) {
	if c.final {
		return
	}
	code := 183
	switch m.Type {
	case isup.ACM:
		if v, ok := m.Get(isup.BackwardCallIndicators); ok {
			if b, err := isup.DecodeBackwardCall(v); err == nil && b.CalledStatus == 1 {
				code = 180
			}
		}
	case isup.CPG:
		e, _ := m.Get(isup.EventInformation)
		if len(e) != 1 {
			return
		}
		switch e[0] & 0x7F {
		case isup.EventAlerting:
			code = 180
		case isup.EventProgress, isup.EventInBand:
		default:
			c.log.Info("ss7: CPG not interworked", "event", e[0]&0x7F)
			return
		}
	}
	r := sip.NewResponse(c.inv.Req, code, c.inv.Tag)
	r.Set("Contact", "<"+ss7URI(c.t.addr)+">")
	join(r, c.answerSDP(), c.encode(m), c.s.variant)
	c.inv.Respond(r)
}

// answer is ANM or CON: both ways through (TS 29.163 §9.2.2.3.5), then the
// 200 with the message (Q.1912.5 §6.7, §6.8).
func (c *ss7Call) answer(m *isup.Message) {
	if c.final {
		return
	}
	sr := h248.SendrecvToken
	if err := c.configure(nil, &sr); err != nil {
		c.log.Warn("ss7: gateway did not through-connect", "err", err)
		c.s.Counters.Failed.Add(1)
		c.releaseCS(rel(41))
		c.fail(500, 41)
		return
	}
	r := sip.NewResponse(c.inv.Req, 200, c.inv.Tag)
	r.Set("Contact", "<"+ss7URI(c.t.addr)+">")
	join(r, c.answerSDP(), c.encode(m), c.s.variant)
	c.final, c.answered = true, true
	c.s.Counters.Answered.Add(1)
	c.inv.Respond(r)
}

// relCS is a REL from the circuit: the gateway is released, the RLC goes
// back when the circuit can be used again (Q.764 §2.3.1 c)), and the SIP-I
// side gets the REL in an error response, BYE or CANCEL (Q.1912.5 §6.11,
// TS 29.163 §7.2.3.2.14).
func (c *ss7Call) relCS(m *isup.Message) {
	c.subtract()
	collision := c.s.sig.Circuits().Released(c.dpc, c.cic)
	c.s.sig.Circuits().Send(c.dpc, c.cic, &isup.Message{Type: isup.RLC})
	if !collision {
		c.s.sig.Circuits().Free(c.dpc, c.cic)
	}
	cause := uint8(causeNormal)
	if b, ok := m.Get(isup.CauseIndicators); ok {
		if v, err := isup.DecodeCause(b); err == nil && v.Value != 0 {
			cause = v.Value
		}
	}
	c.toIMSEnd(m, statusOf(isup.Cause{Value: cause}))
	c.end("released by the CS network")
}

// toIMSEnd ends the SIP-I side with m: an error response to the INVITE we
// answer, a CANCEL of the one we sent, or a BYE.
func (c *ss7Call) toIMSEnd(m *isup.Message, code int) {
	cause := uint8(0)
	if b, ok := m.Get(isup.CauseIndicators); ok {
		if v, err := isup.DecodeCause(b); err == nil {
			cause = v.Value
		}
	}
	switch {
	case c.out && !c.final:
		r := sip.NewResponse(c.inv.Req, code, c.inv.Tag)
		setReason(r, cause)
		join(r, nil, c.encode(m), c.s.variant)
		c.final = true
		c.inv.Respond(r)
	case !c.out && !c.final:
		c.cancel(cause)
	case c.answered || c.final:
		c.bye(m, cause)
	}
}

// inDialog is a request from the MGCF in the call's dialog.
func (c *ss7Call) inDialog(tx *txn.Server) {
	m := tx.Req
	switch m.Method {
	case "BYE":
		tx.Reply(200)
		c.releaseCS(c.relFrom(m, 0))
		c.end("released by the IMS")
	case "CANCEL":
		// RFC 3261 §9.2: 200 to the CANCEL, 487 to the INVITE.
		tx.Reply(200)
		if !c.out || c.final {
			return
		}
		r := sip.NewResponse(c.inv.Req, 487, c.inv.Tag)
		c.final = true
		c.inv.Respond(r)
		c.releaseCS(c.relFrom(m, 0))
		c.end("cancelled by the IMS")
	case "INVITE", "UPDATE":
		// A new offer: Configure IMS Resources (TS 29.163 §9.2.3.3.4).
		b, err := split(m)
		if err != nil {
			tx.Reply(400)
			return
		}
		if b.sdp != nil {
			if err := c.remoteSDP(b.sdp, nil); err != nil {
				tx.Reply(488)
				return
			}
			c.offer, c.at = b.sdp, audioOf(b.sdp)
		}
		r := sip.NewResponse(m, 200, tx.Tag)
		r.Set("Contact", "<"+ss7URI(c.t.addr)+">")
		join(r, c.answerSDP(), nil, c.s.variant)
		tx.Respond(r)
	case "INFO":
		// Q.1912.5 profile C: ISUP messages without a SIP equivalent ride
		// in INFO; they go on the circuit as they are.
		if b, err := split(m); err == nil && b.isup != nil {
			if msg, err := isup.Decode(c.s.variant, b.isup); err == nil {
				c.s.sig.Circuits().Send(c.dpc, c.cic, msg)
			}
		}
		tx.Reply(200)
	case "OPTIONS", "PRACK":
		tx.Reply(200)
	default:
		tx.Reply(405)
	}
}

// --- from the CS network to the IMS: we send the INVITE ---

// message is a call message from a circuit (Signalling).
func (s *SS7) message(opc uint32, cic uint16, m *isup.Message) {
	if m.Type == isup.IAM {
		s.incoming(opc, cic, m)
		return
	}
	if c := s.onCircuit(opc, cic); c != nil {
		c.post(func() { c.fromCS(m) })
		return
	}
	if m.Type == isup.REL {
		// Q.764 §2.3.1 e) or a REL for a call that is gone: RLC.
		s.sig.Circuits().Send(opc, cic, &isup.Message{Type: isup.RLC})
		if !s.sig.Circuits().Released(opc, cic) {
			s.sig.Circuits().Free(opc, cic)
		}
		return
	}
	s.log.Info("ss7: call message for no call", "cic", cic, "type", m.Type.String())
}

func (s *SS7) incoming(opc uint32, cic uint16, iam *isup.Message) {
	ok, dual := s.sig.Circuits().Incoming(opc, cic)
	if !ok {
		if dual {
			s.log.Info("ss7: dual seizure, ours goes on (Q.764 §2.9.1.4)", "cic", cic)
		}
		return
	}
	start := func() { s.startIncoming(opc, cic, iam) }
	if dual {
		// Q.764 §2.9.1.4 — we are not the control exchange: our call backs
		// off without a REL and tries another circuit; theirs goes on.
		if c := s.onCircuit(opc, cic); c != nil {
			c.post(func() { c.backOff(); start() })
			return
		}
	}
	start()
}

func (s *SS7) startIncoming(opc uint32, cic uint16, iam *isup.Message) {
	t := s.byGroup[s.sig.Circuits().GroupOf(opc, cic)]
	if t == nil {
		// No trunk takes calls on this group: Q.850 §2.2.7.3 cause 41.
		s.log.Warn("ss7: IAM on a circuit of no trunk", "cic", cic)
		s.sig.Circuits().Release(opc, cic, rel(41))
		return
	}
	s.Counters.In.Add(1)
	c := s.newCall(t, false)
	c.dpc, c.cic = opc, cic
	c.log = c.log.With("cic", cic)
	s.index(c)
	c.post(func() { c.startIn(iam) })
}

// startIn is TS 29.163 §9.2.3.3: reserve at the gateway, then the INVITE
// with the gateway's SDP and the IAM.
func (c *ss7Call) startIn(iam *isup.Message) {
	if err := c.reserve(nil); err != nil {
		c.log.Warn("ss7: media gateway refused the call", "err", err)
		c.s.Counters.Failed.Add(1)
		c.s.sig.Circuits().Release(c.dpc, c.cic, rel(41))
		c.end("no media")
		return
	}
	d := c.engine()
	tag := sip.NewTag()
	c.callID = sip.NewTag() + "@" + c.t.addr.Addr().String()
	c.from = "<sip:" + hostOf(c.t.addr) + ">;tag=" + tag
	c.to = "<sip:" + hostOf(c.s.outAddr) + ">"
	c.seq = 1
	r := &sip.Message{Method: "INVITE", RequestURI: "sip:" + hostOf(c.s.outAddr)}
	r.Add("Via", "")
	r.Add("Max-Forwards", "70") // RFC 3261 §8.1.1.6
	r.Add("From", c.from)
	r.Add("To", c.to)
	r.Add("Call-ID", c.callID)
	r.Add("CSeq", "1 INVITE")
	r.Add("Contact", "<"+ss7URI(c.t.addr)+">")
	r.Add("Allow", "INVITE, ACK, CANCEL, BYE, UPDATE, INFO, OPTIONS")
	join(r, c.answerSDP(), c.encode(iam), c.s.variant)
	c.s.index(c)
	c.req = r
	c.send(r, d, func(resp *sip.Message) { c.post(func() { c.inviteResponse(resp) }) }, func() {
		c.post(func() {
			if !c.final {
				c.final = true
				c.s.Counters.Failed.Add(1)
				c.releaseCS(rel(causeOf(408)))
				c.end("INVITE not answered")
			}
		})
	})
}

func (c *ss7Call) engine() transport.Dest { return transport.Dest{Network: "tcp", Addr: c.s.outAddr} }

// send starts a client transaction toward the MGCF.
func (c *ss7Call) send(r *sip.Message, d transport.Dest, resp func(*sip.Message), failed func()) {
	via := c.t.layer.Via(d, sip.NewBranch())
	r.Del("Via")
	r.Prepend("Via", via.String())
	if _, err := c.t.layer.Send(r, d, c.s.timers, txn.Callbacks{Response: resp, Failed: func(error) {
		if failed != nil {
			failed()
		}
	}}); err != nil {
		c.log.Warn("ss7: SIP request not sent", "method", r.Method, "err", err)
		if failed != nil {
			failed()
		}
	}
}

// inviteResponse is a response to our INVITE (TS 29.163 §9.2.3.3.4-7).
func (c *ss7Call) inviteResponse(r *sip.Message) {
	code := r.StatusCode
	if code < 101 {
		return
	}
	if c.ended {
		if code < 300 && code >= 200 {
			c.ack(r)
			c.bye(rel(causeNormal), causeNormal)
		}
		return
	}
	b, _ := split(r)
	var msg *isup.Message
	if b.isup != nil {
		msg, _ = isup.Decode(c.s.variant, b.isup)
	}
	if code >= 300 {
		c.final = true
		if c.cancelled {
			c.end("cancelled")
			return
		}
		m := c.relFrom(r, code)
		c.releaseCS(m)
		c.end(fmt.Sprintf("refused: %d", code))
		return
	}
	if t := stripAngle(r.Get("Contact")); t != "" {
		c.target = t
	}
	if rr, err := r.List("Record-Route"); err == nil && len(rr) > 0 {
		c.route = nil
		for i := len(rr) - 1; i >= 0; i-- { // RFC 3261 §12.1.2: reversed
			c.route = append(c.route, rr[i])
		}
	}
	if code < 200 {
		if b.sdp != nil {
			_ = c.remoteSDP(b.sdp, nil)
		}
		// The MGCF's SIP-I 18x carries the ACM or CPG it made by TS 29.163.
		if msg != nil && (msg.Type == isup.ACM || msg.Type == isup.CPG) {
			if msg.Type == isup.ACM {
				c.acm = true
			}
			c.s.sig.Circuits().Send(c.dpc, c.cic, msg)
		}
		if code == 180 && !earlyMedia(r) {
			c.tone(true) // TS 29.163 §9.2.3.3.5
		}
		return
	}
	// 2xx
	if c.final {
		c.ack(r) // a retransmission
		return
	}
	c.final, c.answered = true, true
	c.to = r.Get("To")
	c.ack(r)
	c.tone(false) // §9.2.3.3.6
	sr := h248.SendrecvToken
	var remote []byte
	if b.sdp != nil {
		var err error
		if remote, err = c.remoteOf(b.sdp); err != nil {
			c.log.Warn("ss7: answer unusable", "err", err)
		}
	}
	if err := c.configure(remote, &sr); err != nil { // §9.2.3.3.7
		c.log.Warn("ss7: gateway did not through-connect", "err", err)
		c.s.Counters.Failed.Add(1)
		c.bye(rel(41), 41)
		c.releaseCS(rel(41))
		c.end("gateway failed")
		return
	}
	if msg == nil || msg.Type != isup.ANM && msg.Type != isup.CON {
		msg = &isup.Message{Type: isup.ANM}
		if !c.acm {
			// TS 29.163 §7.2.3.2.10: a 200 with no ACM sent gives CON.
			msg = &isup.Message{Type: isup.CON}
			msg.Add(isup.BackwardCallIndicators, backward(0))
		}
	}
	c.s.Counters.Answered.Add(1)
	c.s.sig.Circuits().Send(c.dpc, c.cic, msg)
}

// earlyMedia: a P-Early-Media header authorising backward media (RFC 5009
// §3: sendrecv or sendonly).
func earlyMedia(r *sip.Message) bool {
	v := strings.ToLower(r.Get("P-Early-Media"))
	return strings.Contains(v, "sendrecv") || strings.Contains(v, "sendonly")
}

// ack is the ACK for a 2xx (RFC 3261 §13.2.2.4): not a transaction.
func (c *ss7Call) ack(r *sip.Message) {
	a := c.dialogRequest("ACK", seqOf(r))
	a.Set("To", r.Get("To"))
	d := c.engine()
	v := c.t.layer.Via(d, sip.NewBranch())
	a.Prepend("Via", v.String())
	c.t.Send(d, a.Bytes(), nil)
}

// cancel ends our INVITE before its final response (RFC 3261 §9.1), with the
// cause (TS 29.163 §7.2.3.2.14).
func (c *ss7Call) cancel(cause uint8) {
	if c.cancelled || c.req == nil {
		return
	}
	c.cancelled = true
	r := &sip.Message{Method: "CANCEL", RequestURI: c.req.RequestURI}
	for _, h := range []string{"Via", "Max-Forwards", "From", "To", "Call-ID"} {
		r.Add(h, c.req.Get(h))
	}
	r.Add("CSeq", strconv.Itoa(int(seqOf(c.req)))+" CANCEL")
	setReason(r, cause)
	if _, err := c.t.layer.Send(r, c.engine(), c.s.timers, txn.Callbacks{Response: func(*sip.Message) {}, Failed: func(error) {}}); err != nil {
		c.log.Warn("ss7: CANCEL not sent", "err", err)
	}
}

// bye ends the dialog with the REL in it (Q.1912.5 §6.11).
func (c *ss7Call) bye(m *isup.Message, cause uint8) {
	c.seq++
	r := c.dialogRequest("BYE", c.seq)
	setReason(r, cause)
	join(r, nil, c.encode(m), c.s.variant)
	c.send(r, c.engine(), func(*sip.Message) {}, nil)
}

// dialogRequest builds a request in the dialog (RFC 3261 §12.2.1.1).
func (c *ss7Call) dialogRequest(method string, seq uint32) *sip.Message {
	r := &sip.Message{Method: method, RequestURI: c.target}
	if r.RequestURI == "" {
		r.RequestURI = "sip:" + hostOf(c.s.outAddr)
	}
	r.Add("Max-Forwards", "70")
	for _, v := range c.route {
		r.Add("Route", v)
	}
	r.Add("From", c.from)
	r.Add("To", c.to)
	r.Add("Call-ID", c.callID)
	r.Add("CSeq", strconv.FormatUint(uint64(seq), 10)+" "+method)
	return r
}

// backOff is Q.764 §2.9.1.4: our IAM met theirs on the circuit and we are
// not the control exchange. The circuit is theirs now; ours is tried again on
// another circuit of the group, in the same context.
func (c *ss7Call) backOff() {
	if !c.out || c.final || c.gw == nil {
		return
	}
	c.s.mu.Lock()
	if k := (cicKey{c.dpc, c.cic}); c.s.byCIC[k] == c {
		delete(c.s.byCIC, k)
	}
	c.s.mu.Unlock()
	if _, err := c.request(&h248.Action{Context: c.ctx, Commands: []*h248.Command{h248.SubtractCommand(c.term)}}); err != nil {
		c.log.Warn("ss7: TDM termination not released after dual seizure", "err", err)
	}
	dpc, cic, ok := c.s.sig.Circuits().SeizeIn(c.t.group)
	if !ok {
		c.subtract()
		c.fail(503, 34)
		return
	}
	c.dpc, c.cic, c.term = dpc, cic, c.s.groups[c.t.group].Terms[cic]
	c.s.index(c)
	sr := h248.SendrecvToken
	if _, err := c.request(&h248.Action{Context: c.ctx, Commands: []*h248.Command{
		h248.AddCommand(c.term, h248.MediaDescriptor(h248.Stream{Mode: &sr}))}}); err != nil {
		c.s.sig.Circuits().Free(dpc, cic)
		c.subtract()
		c.fail(503, 41)
		return
	}
	b, _ := split(c.inv.Req)
	if iam, err := isup.Decode(c.s.variant, b.isup); err == nil {
		c.s.sig.Circuits().Send(dpc, cic, iam)
	}
	c.log.Info("ss7: call moved to another circuit after a dual seizure", "cic", cic)
}

// gatewayEvent: a gateway gone or out of service at once ends its calls (TS
// 29.163 §9.2.7.1.2: "MGW Out-of-Service ... Forced"). Cause 41 (Q.850
// §2.2.7.3).
func (s *SS7) gatewayEvent(e h248.Event) {
	if e.Kind != h248.EventDown && !(e.Kind == h248.EventOutOfService && e.Forced) {
		return
	}
	s.mu.Lock()
	var calls []*ss7Call
	for _, c := range s.byID {
		calls = append(calls, c)
	}
	s.mu.Unlock()
	for _, c := range calls {
		c.post(func() {
			if c.gw == nil || c.gw.Name() != e.Gateway {
				return
			}
			c.s.Counters.Failed.Add(1)
			c.ctx = h248.NullContext // nothing to ask of the gateway
			c.releaseCS(rel(41))
			c.toIMSEnd(rel(41), 480)
			c.end("media gateway lost")
		})
	}
}

// --- SDP ---

var errNoCodec = errors.New("no offered codec is one of megaco.codecs")

// mgwCodec is one of megaco.codecs.
type mgwCodec struct {
	name, rate, chans string
	pt                int
}

// staticPT are RFC 3551 table 4's static payload types for audio.
var staticPT = map[string]int{"pcmu/8000": 0, "gsm/8000": 3, "g723/8000": 4, "pcma/8000": 8, "g722/8000": 9, "g729/8000": 18}

// mgwCodecs reads "name/rate[/channels]" entries; dynamic payload types are
// numbered from 96 (RFC 3551 §6).
func mgwCodecs(list []string) ([]mgwCodec, error) {
	if len(list) == 0 {
		return nil, errors.New("at least one codec is required")
	}
	var out []mgwCodec
	seen := map[string]bool{}
	dyn := 96
	for _, v := range list {
		f := strings.Split(v, "/")
		if len(f) < 2 || len(f) > 3 || !sip.IsToken(f[0]) || strings.Trim(f[1], "0123456789") != "" || f[1] == "" ||
			len(f) == 3 && (f[2] == "" || strings.Trim(f[2], "0123456789") != "") {
			return nil, fmt.Errorf("%q must be name/rate or name/rate/channels, as in an rtpmap", v)
		}
		key := strings.ToLower(f[0] + "/" + f[1])
		if seen[key] {
			return nil, fmt.Errorf("%q twice", v)
		}
		seen[key] = true
		c := mgwCodec{name: f[0], rate: f[1]}
		if len(f) == 3 {
			c.chans = f[2]
		}
		if pt, ok := staticPT[key]; ok && c.chans == "" {
			c.pt = pt
		} else {
			if dyn > 127 {
				return nil, errors.New("too many codecs")
			}
			c.pt, dyn = dyn, dyn+1
		}
		out = append(out, c)
	}
	return out, nil
}

func (c mgwCodec) matches(f sdp.Format) bool {
	return strings.EqualFold(c.name, f.Name) && c.rate == f.Rate
}

// localOffer is the Local descriptor of Reserve IMS Connection Point: the
// codecs, with the address and port left to the gateway ("$", TS 29.332
// §A.15 example). Toward an offer, only its codecs that we take, with its
// payload types; else ours. OPEN: with no offer the IP version cannot be
// derived; IP4 is asked.
func (c *ss7Call) localOffer() ([]byte, error) {
	ip := "IP4"
	type pt struct {
		n    string
		line string // rtpmap, "" for a static type
	}
	var pts []pt
	if c.offer != nil {
		list, err := sdp.Parse(c.offer)
		if err != nil || c.at < 0 || c.at >= len(list) {
			return nil, errNoCodec
		}
		if list[c.at].Addr.Is6() && !list[c.at].Addr.Is4In6() {
			ip = "IP6"
		}
		for _, f := range list[c.at].Formats() {
			for _, k := range c.s.codecs {
				if k.matches(f) {
					pts = append(pts, pt{f.PT, rtpmap(f.PT, k)})
				}
			}
		}
	} else {
		for _, k := range c.s.codecs {
			p := strconv.Itoa(k.pt)
			l := ""
			if k.pt >= 96 {
				l = rtpmap(p, k)
			}
			pts = append(pts, pt{p, l})
		}
	}
	if len(pts) == 0 {
		return nil, errNoCodec
	}
	var b strings.Builder
	b.WriteString("v=0\r\nc=IN " + ip + " $\r\nm=audio $ RTP/AVP")
	for _, p := range pts {
		b.WriteString(" " + p.n)
	}
	b.WriteString("\r\n")
	for _, p := range pts {
		if p.line != "" {
			b.WriteString(p.line + "\r\n")
		}
	}
	return []byte(b.String()), nil
}

func rtpmap(pt string, k mgwCodec) string {
	l := "a=rtpmap:" + pt + " " + k.name + "/" + k.rate
	if k.chans != "" {
		l += "/" + k.chans
	}
	return l
}

// remoteOf is the Remote descriptor for a SIP description: its audio stream
// alone, with the codecs we take, without the session lines and the
// preconditions (TS 29.332 table A.15/1 lists what the gateway reads).
func (c *ss7Call) remoteOf(desc []byte) ([]byte, error) {
	list, err := sdp.Parse(desc)
	if err != nil {
		return nil, err
	}
	at := audio(list)
	if at < 0 {
		return nil, errNoCodec
	}
	keep := 0
	stripped, err := sdp.Strip(desc, func(i int, f sdp.Format) bool {
		if i != at {
			return false
		}
		for _, k := range c.s.codecs {
			if k.matches(f) {
				keep++
				return false
			}
		}
		return true
	})
	if err != nil {
		return nil, err
	}
	if keep == 0 {
		return nil, errNoCodec
	}
	var sessC, mediaC string
	var media []string
	n := -1
	for _, l := range strings.Split(string(stripped), "\n") {
		l = strings.TrimSuffix(l, "\r")
		switch {
		case strings.HasPrefix(l, "m="):
			n++
			if n == at {
				media = append(media, l)
			}
		case n == -1 && strings.HasPrefix(l, "c="):
			sessC = l
		case n == at && strings.HasPrefix(l, "c="):
			mediaC = l
		case n == at && (strings.HasPrefix(l, "a=") && !isQoS(l) || strings.HasPrefix(l, "b=")):
			media = append(media, l)
		}
	}
	if mediaC == "" {
		mediaC = sessC
	}
	return []byte("v=0\r\n" + mediaC + "\r\n" + strings.Join(media, "\r\n") + "\r\n"), nil
}

// remoteSDP gives the gateway a new remote description.
func (c *ss7Call) remoteSDP(desc []byte, mode *h248.Token) error {
	remote, err := c.remoteOf(desc)
	if err != nil {
		return err
	}
	return c.configure(remote, mode)
}

// answerSDP is our SIP description from the gateway's Local one: with the
// session lines added (RFC 4566 §5: v, o, s, c, t, then media), and, in an
// answer, the offer's other streams refused (port 0, RFC 3264 §6).
func (c *ss7Call) answerSDP() []byte {
	if c.local == nil {
		return nil
	}
	var conn string
	var media []string
	for _, l := range strings.Split(string(c.local), "\n") {
		l = strings.TrimSpace(l)
		switch {
		case strings.HasPrefix(l, "v=") || l == "":
		case strings.HasPrefix(l, "c=") && conn == "":
			conn = l
		case strings.HasPrefix(l, "c="):
		default:
			media = append(media, l)
		}
	}
	f := strings.Fields(strings.TrimPrefix(conn, "c="))
	if len(f) != 3 {
		return nil
	}
	c.version++
	var b strings.Builder
	fmt.Fprintf(&b, "v=0\r\no=- %d %d IN %s %s\r\ns=-\r\n%s\r\nt=0 0\r\n", c.sess, c.version, f[1], f[2], conn)
	ours := strings.Join(media, "\r\n") + "\r\n"
	if c.offer == nil {
		b.WriteString(ours)
		return []byte(b.String())
	}
	list, err := sdp.Parse(c.offer)
	if err != nil {
		b.WriteString(ours)
		return []byte(b.String())
	}
	for i, m := range list {
		if i == c.at {
			b.WriteString(ours)
			continue
		}
		b.WriteString(withPort(m.Line, 0) + "\r\n")
	}
	return []byte(b.String())
}

func audioOf(desc []byte) int {
	list, err := sdp.Parse(desc)
	if err != nil {
		return -1
	}
	return audio(list)
}

// --- small helpers ---

func hostOf(a netip.AddrPort) string {
	if a.Addr().Is6() && !a.Addr().Is4In6() {
		return "[" + a.Addr().String() + "]:" + strconv.Itoa(int(a.Port()))
	}
	return a.String()
}

func withTag(v, tag string) string {
	if tagOf(v) != "" {
		return v
	}
	return v + ";tag=" + tag
}

func stripAngle(v string) string {
	if i := strings.IndexByte(v, '<'); i >= 0 {
		if j := strings.IndexByte(v[i:], '>'); j > 0 {
			return v[i+1 : i+j]
		}
	}
	if i := strings.IndexByte(v, ';'); i >= 0 {
		return strings.TrimSpace(v[:i])
	}
	return strings.TrimSpace(v)
}

func seqOf(m *sip.Message) uint32 {
	f := strings.Fields(m.Get("CSeq"))
	if len(f) == 0 {
		return 0
	}
	n, _ := strconv.ParseUint(f[0], 10, 32)
	return uint32(n)
}

// Calls lists the active calls over circuits.
func (s *SS7) Calls() []SS7Call {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []SS7Call
	for _, c := range s.byCIC {
		out = append(out, SS7Call{Trunk: c.t.name, CIC: c.cic, Outgoing: c.out})
	}
	return out
}

// SS7Call is a call over a circuit, for the API.
type SS7Call struct {
	Trunk    string
	CIC      uint16
	Outgoing bool
}
