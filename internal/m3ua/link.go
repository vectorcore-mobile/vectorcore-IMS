package m3ua

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ASPState is our ASP state toward one SGP, RFC 4666 §4.3.1.
type ASPState uint8

const (
	ASPDown ASPState = iota
	ASPInactive
	ASPActive
)

func (s ASPState) String() string {
	switch s {
	case ASPInactive:
		return "inactive"
	case ASPActive:
		return "active"
	}
	return "down"
}

// diagLen is how much of an offending message an Error carries. RFC 4666
// §3.8.1: "the first 40 octets" for unsupported class or type.
const diagLen = 40

// link is the ASP toward one SGP over one association.
type link struct {
	node *Node
	cfg  LinkConfig
	log  *slog.Logger

	mu       sync.Mutex
	c        conn
	state    ASPState
	asState  uint16 // from the last Notify AS-State_Change, 0 if none
	standby  bool   // another ASP took over (Notify "Alternate ASP Active")
	lastErr  string
	since    time.Time
	routes   map[Affected]route // what SSNM said about destinations through this link
	seq      uint64
	upu      map[PointCode]string // last DUPU per point code
	ostreams uint16

	dataIn, dataOut, discarded, errorsSent atomic.Uint64
}

type route struct {
	seq         uint64 // the latest entry that covers a point code wins
	unavailable bool
	congestion  uint8
}

func newLink(n *Node, cfg LinkConfig) *link {
	return &link{node: n, cfg: cfg, log: n.log.With("link", cfg.Name), routes: map[Affected]route{}, upu: map[PointCode]string{}}
}

func (l *link) remote() string {
	var s []string
	for _, a := range l.cfg.Remote {
		s = append(s, a.String())
	}
	return fmt.Sprintf("%s:%d", strings.Join(s, ","), l.cfg.Port)
}

// run keeps the link up until ctx ends.
func (l *link) run(ctx context.Context) {
	t := l.node.cfg.Timers
	for {
		c, err := dial(l.cfg.Remote, l.cfg.Port, l.cfg.Local, l.cfg.LocalPort, l.node.cfg.Streams, t.Connect)
		switch {
		case err != nil:
			l.fail("connect to %s: %v", l.remote(), err)
		case c.outStreams() < 2:
			// RFC 4666 §1.4.7 — DATA must not use stream 0.
			l.fail("%s gave %d outbound streams: DATA needs a stream other than 0", l.remote(), c.outStreams())
			_ = c.close()
		case ctx.Err() != nil:
			_ = c.close()
		default:
			l.serve(ctx, c)
		}
		if ctx.Err() != nil {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(t.Reconnect):
		}
	}
}

func (l *link) fail(format string, a ...any) {
	msg := fmt.Sprintf(format, a...)
	l.mu.Lock()
	l.lastErr = msg
	l.mu.Unlock()
	l.log.Warn("m3ua: " + msg)
}

type received struct {
	b      []byte
	stream uint16
}

// pending is the message sent and not yet acknowledged.
type pending uint8

const (
	none pending = iota
	sentUp
	sentActive
)

// serve runs the ASP procedures on one association until it is lost or ctx
// ends.
func (l *link) serve(ctx context.Context, c conn) {
	t := l.node.cfg.Timers
	in := make(chan received, 64)
	var readErr error // written by the reader only, read after in is closed
	var why error     // why serve ended, if not a read error
	go func() {
		defer close(in)
		for {
			b := make([]byte, maxRead)
			n, stream, err := c.read(b)
			if err != nil {
				readErr = err
				return
			}
			in <- received{b[:n], stream}
		}
	}()
	l.mu.Lock()
	l.c, l.ostreams, l.lastErr, l.standby, l.asState = c, c.outStreams(), "", false, 0
	l.mu.Unlock()
	l.log.Info("m3ua: association up", "remote", l.remote(), "out_streams", c.outStreams())
	defer func() {
		_ = c.close()
		for range in {
		}
		l.mu.Lock()
		l.c = nil
		l.mu.Unlock()
		l.setState(ASPDown)
		if ctx.Err() == nil {
			if why == nil {
				why = readErr
			}
			l.fail("association to %s lost: %v", l.remote(), why)
		}
	}()

	s := &session{l: l, c: c, ack: time.NewTimer(t.Ack)}
	defer s.ack.Stop()
	s.up()
	var beat <-chan time.Time
	if t.Beat > 0 {
		tk := time.NewTicker(t.Beat)
		defer tk.Stop()
		beat = tk.C
	}
	heard := time.Now()
	for {
		select {
		case <-ctx.Done():
			s.shutdown(in)
			return
		case r, ok := <-in:
			if !ok {
				return
			}
			heard = time.Now()
			s.handle(r)
		case <-s.ack.C:
			s.resend()
		case now := <-beat:
			// RFC 4666 §4.3.4.6 — nothing heard for 2*T(beat): the peer is gone.
			if now.Sub(heard) > 2*t.Beat {
				why = fmt.Errorf("no answer to BEAT for %s", now.Sub(heard).Round(time.Millisecond))
				return
			}
			s.send(&Message{Class: ClassASPSM, Type: TypeBEAT}, 0)
		}
	}
}

// session is the state of one association, owned by serve's goroutine.
type session struct {
	l       *link
	c       conn
	ack     *time.Timer
	pending pending
}

func (s *session) send(m *Message, stream uint16) {
	if err := s.c.write(m.Encode(), stream); err != nil {
		s.l.log.Warn("m3ua: send", "message", m.Name(), "error", err)
	}
}

func (s *session) arm(d time.Duration) {
	s.ack.Stop()
	select {
	case <-s.ack.C:
	default:
	}
	s.ack.Reset(d)
}

// up sends ASP Up, RFC 4666 §4.3.4.1.
func (s *session) up() {
	m := &Message{Class: ClassASPSM, Type: TypeASPUP}
	if id := s.l.cfg.ASPIdentifier; id != nil {
		m.AddUint32(TagASPIdentifier, *id)
	}
	s.send(m, 0)
	s.pending = sentUp
	s.arm(s.l.node.cfg.Timers.Ack)
}

// active sends ASP Active, RFC 4666 §4.3.4.3.
func (s *session) active() {
	m := &Message{Class: ClassASPTM, Type: TypeASPAC}
	m.AddUint32(TagTrafficMode, uint32(s.l.cfg.TrafficMode))
	if rc := s.l.cfg.RoutingContext; rc != nil {
		m.AddUint32(TagRoutingContext, *rc)
	}
	s.send(m, 0)
	s.pending = sentActive
	s.arm(s.l.node.cfg.Timers.Ack)
}

// resend: RFC 4666 §4.3.4.1, §4.3.4.3 — at T(ack) the ASP MAY send again.
func (s *session) resend() {
	switch s.pending {
	case sentUp:
		s.up()
	case sentActive:
		s.active()
	}
}

// errorMsg answers a message with Error, RFC 4666 §3.8.1. Never in answer to
// an Error.
func (s *session) errorMsg(code ErrorCode, offending []byte, extra ...Param) {
	if len(offending) >= 4 && offending[2] == byte(ClassMGMT) && offending[3] == TypeERR {
		return
	}
	m := &Message{Class: ClassMGMT, Type: TypeERR}
	m.AddUint32(TagErrorCode, uint32(code))
	m.Params = append(m.Params, extra...)
	if len(offending) > 0 {
		m.Add(TagDiagnostic, append([]byte(nil), offending[:min(len(offending), diagLen)]...))
	}
	s.l.errorsSent.Add(1)
	s.l.log.Info("m3ua: Error sent", "code", code.String())
	s.send(m, 0)
}

func (s *session) handle(r received) {
	// An unknown class or type is answered as such whatever follows the header.
	if len(r.b) >= headerLen && r.b[0] == Version {
		if ok, code := (&Message{Class: Class(r.b[2]), Type: r.b[3]}).Known(); !ok {
			s.errorMsg(code, r.b)
			return
		}
	}
	m, err := Decode(r.b)
	if err != nil {
		var e *Error
		if errors.As(err, &e) {
			s.l.log.Info("m3ua: unreadable message", "error", err)
			s.errorMsg(e.Code, r.b)
		}
		return
	}
	switch m.Class {
	case ClassASPSM:
		s.aspsm(m, r)
	case ClassASPTM:
		s.asptm(m, r)
	case ClassMGMT:
		s.mgmt(m)
	case ClassTransfer:
		s.data(m, r)
	case ClassSSNM:
		s.ssnm(m, r)
	default:
		// RKM: dynamic registration is not supported.
		s.errorMsg(ErrUnsupportedClass, r.b)
	}
}

func (s *session) aspsm(m *Message, r received) {
	l := s.l
	switch m.Type {
	case TypeBEAT:
		// RFC 4666 §3.5.6 — BEAT Ack carries every parameter of the BEAT unchanged.
		s.send(&Message{Class: ClassASPSM, Type: TypeBEATAck, Params: m.Params}, r.stream)
	case TypeBEATAck:
	case TypeASPUPAck:
		was := l.getState()
		if s.pending == sentUp {
			l.setState(ASPInactive)
			s.active()
			return
		}
		// RFC 4666 §4.3.4.1 — an unexpected ASP Up Ack: we are ASP-INACTIVE; if
		// we were not, send an Error and return to the previous state.
		l.setState(ASPInactive)
		if was == ASPActive {
			s.errorMsg(ErrUnexpectedMessage, r.b)
			s.active()
		}
	case TypeASPDNAck:
		// RFC 4666 §4.3.4.2 — an ASP Down Ack we did not ask for: we are
		// ASP-DOWN; return to the previous state.
		was := l.getState()
		l.setState(ASPDown)
		if was != ASPDown {
			s.up()
		}
	default:
		// ASP Up and ASP Down are sent by an ASP, not to one.
		s.errorMsg(ErrUnexpectedMessage, r.b)
	}
}

func (s *session) asptm(m *Message, r received) {
	l := s.l
	switch m.Type {
	case TypeASPACAck:
		if rc := l.cfg.RoutingContext; rc != nil {
			// RFC 4666 §4.3.4.3 — the ack carries the routing contexts it is for.
			rcs, err := m.Uint32s(TagRoutingContext)
			if err != nil || !contains(rcs, *rc) {
				l.log.Info("m3ua: ASP Active Ack for other routing contexts", "routing_context", rcs)
				return
			}
		}
		if l.getState() == ASPInactive || s.pending == sentActive {
			s.pending = none
			s.ack.Stop()
			l.mu.Lock()
			l.standby = false
			l.mu.Unlock()
			l.setState(ASPActive)
			s.audit()
		}
	case TypeASPIAAck:
		// RFC 4666 §4.3.4.4 — an ASP Inactive Ack we did not ask for: we are
		// ASP-INACTIVE; if we were active, return to it.
		was := l.getState()
		if was == ASPDown {
			return
		}
		l.setState(ASPInactive)
		if was == ASPActive {
			s.active()
		}
	default:
		s.errorMsg(ErrUnexpectedMessage, r.b)
	}
}

func (s *session) mgmt(m *Message) {
	l := s.l
	switch m.Type {
	case TypeERR:
		code, _, _ := m.Uint32(TagErrorCode)
		ec := ErrorCode(code)
		l.fail("Error from the SGP: %s", ec)
		l.node.event(Event{Kind: EventError, Link: l.cfg.Name, Error: ec, Text: ec.String()})
		// An Error while ASP Up or ASP Active waits for its ack refuses it
		// (e.g. "Refused - Management Blocking"): try again after the reconnect
		// wait instead of at T(ack).
		if s.pending != none {
			s.arm(l.node.cfg.Timers.Reconnect)
		}
	case TypeNTFY:
		st, ok, err := m.Uint32(TagStatus)
		if !ok || err != nil {
			s.errorMsg(ErrMissingParameter, m.Encode())
			return
		}
		typ, info := uint16(st>>16), uint16(st)
		text := notifyText(typ, info)
		l.log.Info("m3ua: Notify", "status", text)
		l.node.event(Event{Kind: EventNotify, Link: l.cfg.Name, Text: text})
		switch {
		case typ == StatusASStateChange:
			l.mu.Lock()
			l.asState = info
			standby := l.standby
			l.mu.Unlock()
			// RFC 4666 §4.3.4.5 — Notify does not compel an ASP to become
			// active; the ASP decides. Our choice: a standby ASP in Override mode
			// takes the traffic when no ASP has it (AS-PENDING or AS-INACTIVE).
			if standby && l.cfg.TrafficMode == Override && (info == ASPending || info == ASInactive) && s.pending == none {
				s.active()
			}
		case typ == StatusOther && info == OtherAlternateASPActive:
			// RFC 4666 §4.3.4.3 — another ASP overrode us: we are ASP-INACTIVE.
			l.mu.Lock()
			l.standby = true
			l.mu.Unlock()
			if l.getState() == ASPActive {
				l.setState(ASPInactive)
			}
		}
	}
}

func notifyText(typ, info uint16) string {
	switch typ {
	case StatusASStateChange:
		switch info {
		case ASInactive:
			return "AS-INACTIVE"
		case ASActive:
			return "AS-ACTIVE"
		case ASPending:
			return "AS-PENDING"
		}
	case StatusOther:
		switch info {
		case OtherInsufficientResources:
			return "insufficient ASP resources active in AS"
		case OtherAlternateASPActive:
			return "alternate ASP active"
		case OtherASPFailure:
			return "ASP failure"
		}
	}
	return fmt.Sprintf("status type %d information %d", typ, info)
}

// checkContext compares the Network Appearance and Routing Context of a DATA or
// SSNM message with ours and answers a mismatch with Error (RFC 4666 §3.8.1).
func (s *session) checkContext(m *Message, r received) bool {
	l := s.l
	if na, ok, err := m.Uint32(TagNetworkAppearance); err != nil {
		s.errorMsg(ErrParameterField, r.b)
		return false
	} else if ok && l.cfg.NetworkAppearance != nil && na != *l.cfg.NetworkAppearance {
		// RFC 4666 §3.3.1 — the parameter may be present for the receiver's use;
		// with none configured, any value is taken.
		s.errorMsg(ErrInvalidNetworkAppear, r.b, Param{TagNetworkAppearance, binary.BigEndian.AppendUint32(nil, na)})
		return false
	}
	rcs, err := m.Uint32s(TagRoutingContext)
	if err != nil {
		s.errorMsg(ErrParameterField, r.b)
		return false
	}
	if len(rcs) > 0 && (l.cfg.RoutingContext == nil || !contains(rcs, *l.cfg.RoutingContext)) {
		v, _ := m.Get(TagRoutingContext)
		s.errorMsg(ErrInvalidRoutingContext, r.b, Param{TagRoutingContext, v})
		return false
	}
	return true
}

func (s *session) data(m *Message, r received) {
	l := s.l
	if r.stream == 0 {
		// RFC 4666 §1.4.7 rule 1, §3.8.1 "Invalid Stream Identifier".
		s.errorMsg(ErrInvalidStream, r.b)
		return
	}
	if l.getState() != ASPActive {
		// RFC 4666 §3.8.1 — DATA while ASP-INACTIVE is silently discarded.
		l.discarded.Add(1)
		return
	}
	if !s.checkContext(m, r) {
		l.discarded.Add(1)
		return
	}
	b, ok := m.Get(TagProtocolData)
	if !ok {
		s.errorMsg(ErrMissingParameter, r.b)
		return
	}
	pd, err := DecodeProtocolData(b)
	if err != nil {
		s.errorMsg(ErrParameterField, r.b)
		return
	}
	if pd.DPC != l.node.cfg.PointCode {
		// OPEN: RFC 4666 names no Error for DATA routed to another point code;
		// counted and dropped.
		l.discarded.Add(1)
		l.log.Info("m3ua: DATA for another point code dropped", "dpc", pd.DPC.Format(l.node.cfg.Format))
		return
	}
	l.dataIn.Add(1)
	l.node.cfg.OnTransfer(l.cfg.Name, pd)
}

func (s *session) ssnm(m *Message, r received) {
	l := s.l
	if l.getState() == ASPDown {
		return // RFC 4666 §4.3.1 — not expected before ASP Up Ack
	}
	if m.Type == TypeDAUD {
		// DAUD goes from an ASP to an SGP.
		s.errorMsg(ErrUnexpectedMessage, r.b)
		return
	}
	if !s.checkContext(m, r) {
		return
	}
	aff, err := m.AffectedList()
	if err != nil {
		var e *Error
		errors.As(err, &e)
		s.errorMsg(e.Code, r.b)
		return
	}
	f := l.node.cfg.Format
	switch m.Type {
	case TypeDUNA:
		l.setRoutes(aff, true)
	case TypeDAVA, TypeDRST:
		// RFC 4666 §3.4.6 — acting on DRST is optional; a restricted
		// destination can still be used, so it is treated as available.
		l.setRoutes(aff, false)
	case TypeSCON:
		var level uint8
		if b, ok := m.Get(TagCongestion); ok && len(b) == 4 {
			level = b[3]
		}
		l.setCongestion(aff, level)
		for _, a := range aff {
			l.node.event(Event{Kind: EventCongestion, Link: l.cfg.Name, PC: a.PC, Level: level})
		}
		// OPEN: congestion levels (national option, RFC 4666 §3.4.4) do not
		// hold traffic back here; they are shown and passed to the user.
		return
	case TypeDUPU:
		v, ok := m.Get(TagUserCause)
		if !ok || len(v) != 4 {
			s.errorMsg(ErrMissingParameter, r.b)
			return
		}
		// RFC 4666 §3.4.5 — one affected point code, mask 0.
		if len(aff) != 1 || aff[0].Mask != 0 {
			s.errorMsg(ErrInvalidParameterValue, r.b)
			return
		}
		cause, user := binary.BigEndian.Uint16(v), binary.BigEndian.Uint16(v[2:])
		l.mu.Lock()
		l.upu[aff[0].PC] = fmt.Sprintf("user %d cause %d at %s", user, cause, time.Now().UTC().Format(time.RFC3339))
		l.mu.Unlock()
		l.log.Info("m3ua: user part unavailable", "point_code", aff[0].PC.Format(f), "user", user, "cause", cause)
		l.node.event(Event{Kind: EventUserPart, Link: l.cfg.Name, PC: aff[0].PC, User: user, Cause: cause})
		return
	}
	l.node.recheck()
}

// audit sends DAUD for the configured destinations, RFC 4666 §4.5.3
// ("Isolation": the ASP is newly ASP-ACTIVE).
func (s *session) audit() {
	l := s.l
	for _, d := range l.node.cfg.Destinations {
		m := &Message{Class: ClassSSNM, Type: TypeDAUD}
		if na := l.cfg.NetworkAppearance; na != nil {
			m.AddUint32(TagNetworkAppearance, *na)
		}
		if rc := l.cfg.RoutingContext; rc != nil {
			m.AddUint32(TagRoutingContext, *rc)
		}
		// RFC 4666 §3.4.3 — mask 0 in normal operation.
		m.Add(TagAffectedPointCode, EncodeAffected(Affected{PC: d}))
		s.send(m, 1)
	}
}

// shutdown is RFC 4666 §4.9 a): ASP Inactive, ASP Down, each waited for at most
// T(ack), then the SCTP shutdown (by close).
func (s *session) shutdown(in <-chan received) {
	l := s.l
	wait := func(class Class, typ uint8) {
		deadline := time.After(l.node.cfg.Timers.Ack)
		for {
			select {
			case r, ok := <-in:
				if !ok {
					return
				}
				if m, err := Decode(r.b); err == nil && m.Class == class && m.Type == typ {
					return
				}
			case <-deadline:
				return
			}
		}
	}
	if l.getState() == ASPActive {
		m := &Message{Class: ClassASPTM, Type: TypeASPIA}
		if rc := l.cfg.RoutingContext; rc != nil {
			m.AddUint32(TagRoutingContext, *rc)
		}
		s.send(m, 0)
		wait(ClassASPTM, TypeASPIAAck)
	}
	if l.getState() != ASPDown {
		s.send(&Message{Class: ClassASPSM, Type: TypeASPDN}, 0)
		wait(ClassASPSM, TypeASPDNAck)
	}
}

func (l *link) getState() ASPState {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.state
}

func (l *link) setState(st ASPState) {
	l.mu.Lock()
	changed := l.state != st
	l.state = st
	if changed {
		l.since = time.Now()
	}
	if changed && st != ASPActive {
		// RFC 4666 §4.5.2.1 — without the link, nothing is reachable through it;
		// what the SGP said before is stale once it is active again. SSNM that
		// comes while ASP-INACTIVE, before ASP Active Ack (§4.5.1), is kept.
		clear(l.routes)
	}
	l.mu.Unlock()
	if !changed {
		return
	}
	l.log.Info("m3ua: ASP state", "state", st.String())
	l.node.event(Event{Kind: EventLink, Link: l.cfg.Name, State: st})
	l.node.recheck()
}

func (l *link) setRoutes(aff []Affected, unavailable bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, a := range aff {
		l.seq++
		// A wider entry replaces the narrower ones it contains.
		if a.Mask > 0 {
			for k := range l.routes {
				if a.Contains(k) {
					delete(l.routes, k)
				}
			}
		}
		r := l.routes[a]
		r.seq, r.unavailable = l.seq, unavailable
		l.routes[a] = r
	}
}

func (l *link) setCongestion(aff []Affected, level uint8) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, a := range aff {
		r, ok := l.routes[a]
		if !ok {
			l.seq++
			r.seq = l.seq
		}
		r.congestion = level
		l.routes[a] = r
	}
}

// usable tells whether DATA to dpc may go through this link.
func (l *link) usable(dpc PointCode) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.state != ASPActive || l.c == nil {
		return false
	}
	var best route
	for a, r := range l.routes {
		if a.Covers(dpc) && r.seq > best.seq {
			best = r
		}
	}
	return !best.unavailable
}

func (l *link) sendData(pd ProtocolData) error {
	l.mu.Lock()
	c, st, os := l.c, l.state, l.ostreams
	l.mu.Unlock()
	if c == nil || st != ASPActive {
		return ErrNotActive
	}
	m := &Message{Class: ClassTransfer, Type: TypeDATA}
	// RFC 4666 §3.3.1 — Network Appearance, if present, is the first parameter.
	if na := l.cfg.NetworkAppearance; na != nil {
		m.AddUint32(TagNetworkAppearance, *na)
	}
	if rc := l.cfg.RoutingContext; rc != nil {
		m.AddUint32(TagRoutingContext, *rc)
	}
	m.Add(TagProtocolData, pd.Encode())
	// RFC 4666 §1.4.7 — one SLS, one stream, never stream 0.
	stream := 1 + uint16(pd.SLS)%(os-1)
	if err := c.write(m.Encode(), stream); err != nil {
		return err
	}
	l.dataOut.Add(1)
	return nil
}

func (l *link) userPart(pc PointCode) string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.upu[pc]
}

func (l *link) status() LinkStatus {
	f := l.node.cfg.Format
	l.mu.Lock()
	defer l.mu.Unlock()
	s := LinkStatus{
		Name: l.cfg.Name, Remote: l.remote(), State: l.state.String(), Standby: l.standby,
		OutStreams: l.ostreams, LastError: l.lastErr,
		DataIn: l.dataIn.Load(), DataOut: l.dataOut.Load(), Discarded: l.discarded.Load(), ErrorsSent: l.errorsSent.Load(),
	}
	if l.asState != 0 {
		s.ASState = notifyText(StatusASStateChange, l.asState)
	}
	if !l.since.IsZero() {
		s.Since = l.since.UTC().Format(time.RFC3339)
	}
	for a, r := range l.routes {
		name := a.PC.Format(f)
		if a.Mask > 0 {
			name = fmt.Sprintf("%s/%d", name, a.Mask)
		}
		if r.unavailable {
			s.Unavailable = append(s.Unavailable, name)
		}
		if r.congestion > 0 {
			s.Congested = append(s.Congested, fmt.Sprintf("%s level %d", name, r.congestion))
		}
	}
	slices.Sort(s.Unavailable)
	slices.Sort(s.Congested)
	return s
}

func contains(l []uint32, v uint32) bool { return slices.Contains(l, v) }
