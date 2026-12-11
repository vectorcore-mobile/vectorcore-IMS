// Package diameter provides Diameter peer connections over TCP and SCTP:
// CER/CEA, DWR/DWA, DPR/DPA, and request/answer matching (RFC 6733, RFC 3539).
package diameter

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/ishidawataru/sctp"

	"vectorcore-ims/internal/diameter/codec"
)

// State is the peer connection state.
type State int

const (
	StateClosed State = iota
	StateWaitCE       // connected, capabilities exchange not complete
	StateOpen
	StateSuspect // watchdog answer overdue (RFC 3539 §3.4.1)
	StateReopen  // reconnected after a failure, not yet trusted (RFC 3539 §3.4.1 [5])
	StateClosing // DPR sent
)

func (s State) String() string {
	return [...]string{"CLOSED", "WAIT_CE", "OPEN", "SUSPECT", "REOPEN", "CLOSING"}[s]
}

// RFC 3539 §3.4.1 [1] — Twinit lower bound and jitter.
const (
	minWatchdog    = 6 * time.Second
	watchdogJitter = 2 * time.Second
)

// RFC 6733 §2.4 — Application-Id of a relay.
const appRelay = codec.AppRelayAgent

// Errors returned by Request.
var (
	ErrNotOpen = errors.New("diameter: peer not open")
	ErrBusy    = errors.New("diameter: send queue full")
	ErrClosed  = errors.New("diameter: connection closed before the answer arrived")
	ErrSuspect = errors.New("diameter: peer suspect, request abandoned")
)

// Config holds one peer's settings. All timers and limits are required: there
// are no built-in defaults.
type Config struct {
	Name      string
	Address   string // host:port
	Transport string // "tcp" or "sctp"

	LocalFQDN   string
	LocalRealm  string
	ProductName string
	PeerFQDN    string   // expected Origin-Host
	VendorID    uint32   // vendor of AppIDs
	AppIDs      []uint32 // authentication applications

	DialTimeout       time.Duration
	CapabilityTimeout time.Duration // wait for CER/CEA
	DisconnectTimeout time.Duration // wait for DPA
	ReconnectInterval time.Duration // Tc, RFC 6733 §12 (recommended 30 s)
	WatchdogInterval  time.Duration // Twinit, RFC 3539 §3.4.1 (default 30 s, min 6 s)
	MaxMessageBytes   uint32
	QueueLength       int // outbound messages and inbound requests waiting
}

// Validate checks that the configuration is complete.
func (c Config) Validate() error {
	var errs []error
	bad := func(cond bool, msg string) {
		if cond {
			errs = append(errs, fmt.Errorf("diameter peer %q: %s", c.Name, msg))
		}
	}
	bad(c.Name == "", "name is required")
	bad(c.Address == "", "address is required")
	bad(c.Transport != TransportTCP && c.Transport != TransportSCTP, "transport must be tcp or sctp")
	bad(c.LocalFQDN == "" || c.LocalRealm == "", "local FQDN and realm are required")
	bad(c.ProductName == "", "product name is required")
	bad(c.PeerFQDN == "", "peer FQDN is required")
	bad(len(c.AppIDs) == 0, "at least one application is required")
	bad(c.DialTimeout <= 0, "dial timeout must be positive")
	bad(c.CapabilityTimeout <= 0, "capability timeout must be positive")
	bad(c.DisconnectTimeout <= 0, "disconnect timeout must be positive")
	bad(c.ReconnectInterval <= 0, "reconnect interval must be positive")
	bad(c.WatchdogInterval < minWatchdog, "watchdog interval must be at least 6s")
	bad(c.MaxMessageBytes < codec.HeaderLen, "max message bytes is too small")
	bad(c.QueueLength <= 0, "queue length must be positive")
	return errors.Join(errs...)
}

// RequestHandler answers a request from the peer. It must return an answer.
type RequestHandler func(req *codec.Message) *codec.Message

// Peer is one Diameter peer. Start connects out and reconnects; RunInbound
// serves one accepted connection. Use only one of the two per Peer.
//
// The P-CSCF connects to the DRA (operator decision), so the election of
// RFC 6733 §5.6.4 for simultaneous connections is not implemented.
type Peer struct {
	cfg     Config
	handler RequestHandler
	log     *slog.Logger

	mu         sync.Mutex
	state      State
	sess       *session
	remoteFQDN string
	openedAt   time.Time
	failed     bool // the last opened connection was lost
}

// NewPeer creates a peer. handler may be nil if no requests are expected.
func NewPeer(cfg Config, handler RequestHandler, log *slog.Logger) (*Peer, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &Peer{cfg: cfg, handler: handler, log: log.With("diameter_peer", cfg.Name)}, nil
}

// Status is a snapshot for the management API.
type Status struct {
	Name, Transport, State, RemoteFQDN string
	OpenedAt                           time.Time
}

// Status returns the current state.
func (p *Peer) Status() Status {
	p.mu.Lock()
	defer p.mu.Unlock()
	return Status{p.cfg.Name, p.cfg.Transport, p.state.String(), p.remoteFQDN, p.openedAt}
}

// Start connects and keeps reconnecting until ctx ends. It blocks.
func (p *Peer) Start(ctx context.Context) {
	for ctx.Err() == nil {
		conn, err := Dial(p.cfg.Transport, p.cfg.Address, p.cfg.DialTimeout)
		if err == nil {
			err = p.run(ctx, conn, true)
		}
		if ctx.Err() != nil {
			return
		}
		p.log.Warn("diameter connection down", "err", err, "retry_in", p.cfg.ReconnectInterval)
		// RFC 6733 §2.1 — attempts repeat at the fixed Tc interval.
		select {
		case <-ctx.Done():
		case <-time.After(p.cfg.ReconnectInterval):
		}
	}
}

// RunInbound serves one accepted connection until it ends.
func (p *Peer) RunInbound(ctx context.Context, conn net.Conn) error {
	return p.run(ctx, conn, false)
}

// Request sends req and waits for its answer. The Hop-by-Hop Identifier must
// be unique among outstanding requests (codec.NewRequest ensures this).
func (p *Peer) Request(ctx context.Context, req *codec.Message) (*codec.Message, error) {
	return p.request(ctx, req, nil)
}

// request is Request with one extra for Pool: leave, if not nil, is asked when
// the peer turns SUSPECT whether to give up on it.
func (p *Peer) request(ctx context.Context, req *codec.Message, leave func() bool) (*codec.Message, error) {
	p.mu.Lock()
	s, st := p.sess, p.state
	p.mu.Unlock()
	if st != StateOpen {
		return nil, ErrNotOpen
	}
	ch := make(chan *codec.Message, 1)
	id := req.Header.HopByHop
	s.mu.Lock()
	if _, dup := s.pending[id]; dup {
		s.mu.Unlock()
		return nil, fmt.Errorf("diameter: hop-by-hop identifier %08x already in use", id)
	}
	s.pending[id] = ch
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.pending, id)
		s.mu.Unlock()
	}()
	// Taken before sending: a peer that turns SUSPECT as soon as the request
	// is out must still be seen.
	suspect := s.suspectSignal()
	if err := s.send(req); err != nil {
		return nil, err
	}
	for {
		select {
		case ans := <-ch:
			return ans, nil
		case <-s.done:
			return nil, ErrClosed
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-suspect:
			if leave != nil && leave() {
				return nil, ErrSuspect
			}
			suspect = s.suspectSignal()
		}
	}
}

// session is one connection. Its queues die with it, so nothing queued for an
// old connection can be sent on a new one.
type session struct {
	p        *Peer
	conn     net.Conn
	out      chan *codec.Message
	requests chan *codec.Message
	activity chan bool // true: DWA
	ce       chan error
	dpa      chan struct{}
	done     chan struct{}
	once     sync.Once
	err      error

	mu      sync.Mutex
	pending map[uint32]chan *codec.Message
	suspect chan struct{} // closed and replaced each time the peer turns SUSPECT
}

func (s *session) suspectSignal() <-chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.suspect
}

func (s *session) signalSuspect() {
	s.mu.Lock()
	close(s.suspect)
	s.suspect = make(chan struct{})
	s.mu.Unlock()
}

func (s *session) close(err error) {
	s.once.Do(func() {
		s.err = err
		close(s.done)
		_ = s.conn.Close()
	})
}

func (s *session) send(m *codec.Message) error {
	select {
	case <-s.done:
		return ErrClosed
	default:
	}
	select {
	case s.out <- m:
		return nil
	default:
		return ErrBusy
	}
}

// control queues a base-protocol message. It never blocks, so a peer that
// stops reading cannot stall the watchdog or the reader.
func (s *session) control(m *codec.Message) {
	if err := s.send(m); err != nil {
		s.close(err)
	}
}

func (p *Peer) run(ctx context.Context, conn net.Conn, initiator bool) error {
	s := &session{
		p: p, conn: conn,
		out:      make(chan *codec.Message, p.cfg.QueueLength),
		requests: make(chan *codec.Message, p.cfg.QueueLength),
		activity: make(chan bool, 16),
		ce:       make(chan error, 1),
		dpa:      make(chan struct{}, 1),
		done:     make(chan struct{}),
		pending:  make(map[uint32]chan *codec.Message),
		suspect:  make(chan struct{}),
	}
	p.mu.Lock()
	if p.sess != nil {
		p.mu.Unlock()
		_ = conn.Close()
		return errors.New("diameter: peer already connected")
	}
	p.sess, p.state = s, StateWaitCE
	p.mu.Unlock()

	var wg sync.WaitGroup
	defer func() {
		s.close(io.EOF)
		wg.Wait()
		p.mu.Lock()
		// A connection that never opened leaves the previous verdict in place.
		p.failed = p.failed || !p.openedAt.IsZero()
		p.sess, p.state, p.openedAt = nil, StateClosed, time.Time{}
		p.mu.Unlock()
	}()
	wg.Go(s.writeLoop)
	wg.Go(func() { s.readLoop(initiator) })

	if initiator {
		s.control(p.capabilities(codec.NewRequest(codec.CmdCapabilitiesExchange, codec.AppDiameterCommon), conn))
	}
	timeout := time.NewTimer(p.cfg.CapabilityTimeout)
	defer timeout.Stop()
	select {
	case err := <-s.ce:
		if err != nil {
			return err
		}
	case <-timeout.C:
		return errors.New("diameter: capabilities exchange timeout")
	case <-s.done:
		return s.err
	case <-ctx.Done():
		return ctx.Err()
	}
	p.log.Info("diameter peer open", "remote", p.Status().RemoteFQDN, "transport", p.cfg.Transport)

	// The handler is not waited for: it may outlive the connection, and its
	// late answer is then dropped by send.
	go s.handlerLoop()
	wg.Go(s.watchdogLoop)

	select {
	case <-s.done:
		return s.err
	case <-ctx.Done():
	}
	p.setState(StateClosing)
	dpr := p.base(codec.NewRequest(codec.CmdDisconnectPeer, codec.AppDiameterCommon))
	// RFC 6733 §5.4.3 — Disconnect-Cause REBOOTING (0).
	dpr.Add(codec.NewUint32(codec.CodeDisconnectCause, 0, codec.FlagMandatory, 0))
	s.control(dpr.Build())
	t := time.NewTimer(p.cfg.DisconnectTimeout)
	defer t.Stop()
	select {
	case <-s.dpa:
	case <-t.C:
	case <-s.done:
	}
	return ctx.Err()
}

func (p *Peer) setState(st State) {
	p.mu.Lock()
	p.state = st
	p.mu.Unlock()
}

func (s *session) writeLoop() {
	for {
		select {
		case <-s.done:
			return
		case m := <-s.out:
			if err := s.write(m); err != nil {
				s.close(err)
				return
			}
		}
	}
}

func (s *session) write(m *codec.Message) error {
	b, err := m.Encode()
	if err != nil {
		return err
	}
	for len(b) > 0 {
		n, err := s.conn.Write(b)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}

func (s *session) readLoop(initiator bool) {
	for {
		m, err := codec.DecodeMessage(s.conn, s.p.cfg.MaxMessageBytes)
		if err != nil {
			s.close(err)
			return
		}
		if !s.dispatch(m, initiator) {
			return
		}
	}
}

// dispatch handles one message and reports whether to keep reading. It never
// runs application code, so base-protocol messages are always answered.
func (s *session) dispatch(m *codec.Message, initiator bool) bool {
	p := s.p
	st := p.stateOf(s)
	cmd, isReq := m.Header.CommandCode, m.IsRequest()
	if st == StateWaitCE {
		// RFC 6733 §5.6 — only the capabilities exchange is valid here.
		if cmd != codec.CmdCapabilitiesExchange || isReq == initiator {
			s.close(fmt.Errorf("diameter: command %d before capabilities exchange", cmd))
			return false
		}
		if isReq {
			return s.handleCER(m)
		}
		return s.handleCEA(m)
	}
	// RFC 3539 §3.4.1 [2] — any message resets Tw.
	select {
	case s.activity <- cmd == codec.CmdDeviceWatchdog && !isReq:
	case <-s.done:
		return false
	}
	switch {
	case cmd == codec.CmdDeviceWatchdog && isReq:
		s.control(p.answer(m, codec.DiameterSuccess).Build())
	case cmd == codec.CmdDeviceWatchdog:
	case cmd == codec.CmdDisconnectPeer && isReq:
		// RFC 6733 §5.4 — the DPA is sent and the DPR sender closes. The
		// DisconnectTimeout bounds a sender that does not.
		s.control(p.answer(m, codec.DiameterSuccess).Build())
		p.setState(StateClosing)
		time.AfterFunc(p.cfg.DisconnectTimeout, func() { s.close(errors.New("diameter: peer disconnected (DPR)")) })
	case cmd == codec.CmdDisconnectPeer:
		select {
		case s.dpa <- struct{}{}:
		default:
		}
	case isReq:
		select {
		case s.requests <- m:
		default:
			// RFC 6733 §7.1.3 — DIAMETER_TOO_BUSY, protocol error (E bit).
			s.control(p.protocolError(m, codec.DiameterTooBusy))
		}
	default:
		s.mu.Lock()
		ch := s.pending[m.Header.HopByHop]
		delete(s.pending, m.Header.HopByHop)
		s.mu.Unlock()
		// RFC 6733 §3 — an unknown Hop-by-Hop Identifier is discarded.
		if ch != nil {
			ch <- m
		}
	}
	return true
}

func (p *Peer) stateOf(s *session) State {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.sess != s {
		return StateClosed
	}
	return p.state
}

func (s *session) handlerLoop() {
	for {
		select {
		case <-s.done:
			return
		case req := <-s.requests:
			var ans *codec.Message
			if s.p.handler != nil {
				ans = s.p.handler(req)
			}
			if ans == nil {
				// RFC 6733 §7.1.5 — DIAMETER_UNABLE_TO_COMPLY.
				ans = s.p.answer(req, codec.DiameterUnableToComply).Build()
			}
			if err := s.send(ans); err != nil {
				s.p.log.Warn("diameter answer not sent", "err", err)
			}
		}
	}
}

// watchdogLoop implements RFC 3539 §3.4.1 and Appendix A.
//
// One departure: Appendix A throws away other messages received in REOPEN.
// They are handled here. The reason was that Pool sent on a REOPEN peer when
// it had no other; since 2026-12-05 it no longer does (RFC 3539 §3.4.1 [5]).
// OPEN: RFC 3539 Appendix A — should messages received in REOPEN now be
// thrown away, as the appendix says? Not changed without a decision.
func (s *session) watchdogLoop() {
	p := s.p
	tw := func() time.Duration {
		return p.cfg.WatchdogInterval - watchdogJitter + rand.N(2*watchdogJitter)
	}
	dwr := func() {
		s.control(p.base(codec.NewRequest(codec.CmdDeviceWatchdog, codec.AppDiameterCommon)).
			Add(codec.NewUint32(codec.CodeOriginStateID, 0, codec.FlagMandatory, codec.OriginStateID())).Build())
	}
	pending, numDWA := false, 0
	if p.stateOf(s) == StateReopen {
		dwr()
		pending = true
	}
	t := time.NewTimer(tw())
	defer t.Stop()
	for {
		select {
		case <-s.done:
			return
		case dwa := <-s.activity:
			if dwa {
				pending = false
			}
			switch p.stateOf(s) {
			case StateReopen:
				if dwa {
					if numDWA++; numDWA == 3 {
						p.swapState(s, StateReopen, StateOpen)
					}
				}
			case StateSuspect:
				p.swapState(s, StateSuspect, StateOpen)
				t.Reset(tw())
			default:
				t.Reset(tw())
			}
		case <-t.C:
			st := p.stateOf(s)
			switch {
			case st == StateSuspect, st == StateReopen && pending && numDWA < 0:
				s.close(errors.New("diameter: watchdog expired"))
				return
			case !pending:
				dwr()
				pending = true
			case st == StateReopen:
				numDWA = -1
			default:
				p.swapState(s, StateOpen, StateSuspect)
				s.signalSuspect()
			}
			t.Reset(tw())
		}
	}
}

func (p *Peer) swapState(s *session, from, to State) {
	p.mu.Lock()
	if p.sess == s && p.state == from {
		p.state = to
		if to == StateOpen {
			p.failed = false
		}
	}
	p.mu.Unlock()
}

func (p *Peer) base(b *codec.Builder) *codec.Builder {
	return b.NonProxiable().Add(
		codec.NewString(codec.CodeOriginHost, 0, codec.FlagMandatory, p.cfg.LocalFQDN),
		codec.NewString(codec.CodeOriginRealm, 0, codec.FlagMandatory, p.cfg.LocalRealm))
}

func (p *Peer) answer(req *codec.Message, result uint32) *codec.Builder {
	b := codec.NewAnswer(req)
	if sid := req.FindAVP(codec.CodeSessionID, 0); sid != nil {
		b.Add(sid)
	}
	b.Add(
		codec.NewUint32(codec.CodeResultCode, 0, codec.FlagMandatory, result),
		codec.NewString(codec.CodeOriginHost, 0, codec.FlagMandatory, p.cfg.LocalFQDN),
		codec.NewString(codec.CodeOriginRealm, 0, codec.FlagMandatory, p.cfg.LocalRealm))
	// RFC 6733 §6.2 — Proxy-Info is returned in the same order.
	return b.Add(req.FindAVPs(codec.CodeProxyInfo, 0)...)
}

func (p *Peer) protocolError(req *codec.Message, result uint32) *codec.Message {
	m := p.answer(req, result).Build()
	m.Header.Flags |= codec.FlagError
	return m
}

// capabilities adds the CER/CEA AVPs (RFC 6733 §5.3.1, §5.3.2).
func (p *Peer) capabilities(b *codec.Builder, conn net.Conn) *codec.Message {
	if !b.Build().IsRequest() {
		b.NonProxiable()
	} else {
		p.base(b)
	}
	for _, ip := range hostIPs(conn.LocalAddr()) {
		b.Add(codec.NewAddress(codec.CodeHostIPAddress, 0, codec.FlagMandatory, ip))
	}
	b.Add(
		codec.NewUint32(codec.CodeVendorID, 0, codec.FlagMandatory, 0),
		codec.NewString(codec.CodeProductName, 0, 0, p.cfg.ProductName),
		codec.NewUint32(codec.CodeOriginStateID, 0, codec.FlagMandatory, codec.OriginStateID()))
	if p.cfg.VendorID != 0 {
		b.Add(codec.NewUint32(codec.CodeSupportedVendorID, 0, codec.FlagMandatory, p.cfg.VendorID))
	}
	for _, app := range p.cfg.AppIDs {
		auth := codec.NewUint32(codec.CodeAuthApplicationID, 0, codec.FlagMandatory, app)
		if p.cfg.VendorID == 0 {
			b.Add(auth)
			continue
		}
		// NewGrouped only fails if a child cannot be encoded; these always can.
		g, _ := codec.NewGrouped(codec.CodeVendorSpecificApplicationID, 0, codec.FlagMandatory, []*codec.AVP{
			codec.NewUint32(codec.CodeVendorID, 0, codec.FlagMandatory, p.cfg.VendorID), auth})
		b.Add(g)
	}
	return b.Build()
}

func (s *session) handleCER(m *codec.Message) bool {
	p := s.p
	reject := func(ans *codec.Message, why string) bool {
		// Written directly: no other message is in flight before the CEA.
		_ = s.write(ans)
		s.close(errors.New("diameter: " + why))
		return false
	}
	if !p.expected(m) {
		// RFC 6733 §5.3 — unknown peer.
		return reject(p.protocolError(m, codec.DiameterUnknownPeer), "CER from unknown peer")
	}
	if !p.commonApp(m) {
		// RFC 6733 §5.3 — no common application.
		return reject(p.answer(m, codec.DiameterNoCommonApp).Build(), "no common application")
	}
	s.control(p.capabilities(p.answer(m, codec.DiameterSuccess), s.conn))
	s.opened(m)
	return true
}

func (s *session) handleCEA(m *codec.Message) bool {
	var err error
	rc := m.FindAVP(codec.CodeResultCode, 0)
	switch {
	case rc == nil:
		err = errors.New("diameter: CEA without Result-Code")
	default:
		if v, e := rc.Uint32(); e != nil || v != codec.DiameterSuccess {
			err = fmt.Errorf("diameter: CEA Result-Code %d", v)
		} else if !s.p.expected(m) {
			err = errors.New("diameter: CEA from unexpected Origin-Host")
		} else if !s.p.commonApp(m) {
			err = errors.New("diameter: no common application")
		}
	}
	if err != nil {
		s.close(err)
		return false
	}
	s.opened(m)
	return true
}

func (s *session) opened(m *codec.Message) {
	p := s.p
	p.mu.Lock()
	if p.state == StateWaitCE {
		p.state, p.openedAt, p.remoteFQDN = StateOpen, time.Now(), originHost(m)
		if p.failed {
			p.state = StateReopen
		}
	}
	p.mu.Unlock()
	s.ce <- nil
}

func originHost(m *codec.Message) string {
	if a := m.FindAVP(codec.CodeOriginHost, 0); a != nil {
		return string(a.Data)
	}
	return ""
}

func (p *Peer) expected(m *codec.Message) bool {
	return strings.EqualFold(originHost(m), p.cfg.PeerFQDN)
}

func (p *Peer) commonApp(m *codec.Message) bool {
	apps := m.FindAVPs(codec.CodeAuthApplicationID, 0)
	for _, g := range m.FindAVPs(codec.CodeVendorSpecificApplicationID, 0) {
		if kids, err := codec.DecodeGrouped(g); err == nil {
			apps = append(apps, kids...)
		}
	}
	for _, a := range apps {
		if a.Code != codec.CodeAuthApplicationID {
			continue
		}
		v, err := a.Uint32()
		if err != nil {
			continue
		}
		// RFC 6733 §5.3 — a relay has every application in common.
		if v == appRelay {
			return true
		}
		for _, own := range p.cfg.AppIDs {
			if v == own {
				return true
			}
		}
	}
	return false
}

func hostIPs(addr net.Addr) []net.IP {
	switch a := addr.(type) {
	case *net.TCPAddr:
		return []net.IP{a.IP}
	case *sctp.SCTPAddr:
		var ips []net.IP
		for _, ip := range a.IPAddrs {
			ips = append(ips, ip.IP)
		}
		return ips
	}
	return nil
}
