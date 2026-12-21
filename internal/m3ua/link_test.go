package m3ua

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/ishidawataru/sctp"
)

// fakeSGP is the SGP end of an association, driven by the test.
type fakeSGP struct {
	t    *testing.T
	ln   *sctp.SCTPListener
	port uint16

	mu sync.Mutex
	c  *sctp.SCTPConn
	in chan got
}

type got struct {
	m      *Message
	raw    []byte
	stream uint16
}

func newSGP(t *testing.T) *fakeSGP {
	t.Helper()
	ln, err := sctp.ListenSCTPExt("sctp", &sctp.SCTPAddr{IPAddrs: []net.IPAddr{{IP: net.IPv4(127, 0, 0, 1)}}}, sctp.InitMsg{NumOstreams: 4, MaxInstreams: 4})
	if err != nil {
		t.Skipf("SCTP not available here: %v", err)
	}
	s := &fakeSGP{t: t, ln: ln, port: uint16(ln.Addr().(*sctp.SCTPAddr).Port), in: make(chan got, 64)}
	go s.accept()
	t.Cleanup(func() {
		_ = ln.Close()
		s.drop()
	})
	return s
}

func (s *fakeSGP) accept() {
	for {
		c, err := s.ln.AcceptSCTP()
		if err != nil {
			return
		}
		if err := c.SubscribeEvents(sctp.SCTP_EVENT_DATA_IO); err != nil {
			s.t.Error(err)
		}
		s.mu.Lock()
		s.c = c
		s.mu.Unlock()
		go func() {
			for {
				b := make([]byte, maxRead)
				n, info, err := c.SCTPRead(b)
				if err != nil {
					return
				}
				m, err := Decode(b[:n])
				if err != nil {
					s.t.Errorf("SGP cannot read %x: %v", b[:n], err)
					continue
				}
				if info == nil || info.PPID != PPID {
					// The library gives the PPID in network order.
					if info == nil || info.PPID != PPID<<24 {
						s.t.Errorf("PPID %+v", info)
					}
				}
				var stream uint16
				if info != nil {
					stream = info.Stream
				}
				s.in <- got{m, b[:n], stream}
			}
		}()
	}
}

// drop ends the association.
func (s *fakeSGP) drop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.c != nil {
		_ = s.c.Close()
		s.c = nil
	}
}

func (s *fakeSGP) send(m *Message, stream uint16) {
	s.sendRaw(m.Encode(), stream)
}

func (s *fakeSGP) sendRaw(b []byte, stream uint16) {
	s.t.Helper()
	s.mu.Lock()
	c := s.c
	s.mu.Unlock()
	if c == nil {
		s.t.Fatal("no association")
	}
	if _, err := c.SCTPWrite(b, &sctp.SndRcvInfo{Stream: stream, PPID: PPID}); err != nil {
		s.t.Fatal(err)
	}
}

// expect waits for the next message, which must be of the class and type.
func (s *fakeSGP) expect(class Class, typ uint8) got {
	s.t.Helper()
	select {
	case g := <-s.in:
		if g.m.Class != class || g.m.Type != typ {
			s.t.Fatalf("got %v, want class %d type %d", g.m, class, typ)
		}
		return g
	case <-time.After(3 * time.Second):
		s.t.Fatalf("nothing received, want class %d type %d", class, typ)
	}
	return got{}
}

func (s *fakeSGP) quiet(d time.Duration) {
	s.t.Helper()
	select {
	case g := <-s.in:
		s.t.Fatalf("unexpected %v", g.m)
	case <-time.After(d):
	}
}

// bringUp answers ASP Up and ASP Active.
func (s *fakeSGP) bringUp() {
	s.t.Helper()
	s.expect(ClassASPSM, TypeASPUP)
	s.send(&Message{Class: ClassASPSM, Type: TypeASPUPAck}, 0)
	g := s.expect(ClassASPTM, TypeASPAC)
	ack := &Message{Class: ClassASPTM, Type: TypeASPACAck, Params: g.m.Params}
	s.send(ack, 0)
}

type recorder struct {
	mu       sync.Mutex
	transfer []ProtocolData
	events   []Event
	ch       chan struct{}
}

func (r *recorder) onTransfer(_ string, pd ProtocolData) {
	r.mu.Lock()
	r.transfer = append(r.transfer, pd)
	r.mu.Unlock()
	r.ch <- struct{}{}
}

func (r *recorder) onEvent(e Event) {
	r.mu.Lock()
	r.events = append(r.events, e)
	r.mu.Unlock()
}

func (r *recorder) has(k EventKind, pc PointCode) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, e := range r.events {
		if e.Kind == k && e.PC == pc {
			return true
		}
	}
	return false
}

const (
	ourPC  PointCode = 0x0101
	farPC  PointCode = 0x0202
	farPC2 PointCode = 0x0203
)

func u32(v uint32) *uint32 { return &v }

func startNode(t *testing.T, sgp *fakeSGP, edit func(*Config)) (*Node, *recorder) {
	t.Helper()
	r := &recorder{ch: make(chan struct{}, 16)}
	cfg := Config{
		PointCode: ourPC, Format: ITU, NI: 2, Streams: 4,
		Destinations: []PointCode{farPC},
		Links: []LinkConfig{{
			Name: "stp1", Remote: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Port: sgp.port,
			RoutingContext: u32(7), ASPIdentifier: u32(42), TrafficMode: Override,
		}},
		Timers:     Timers{Ack: 300 * time.Millisecond, Connect: time.Second, Reconnect: 200 * time.Millisecond},
		OnTransfer: r.onTransfer, OnEvent: r.onEvent,
	}
	if edit != nil {
		edit(&cfg)
	}
	n, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		n.Run(ctx)
		close(done)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	return n, r
}

func waitFor(t *testing.T, what string, f func() bool) {
	t.Helper()
	for end := time.Now().Add(3 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if f() {
			return
		}
	}
	t.Fatalf("timed out waiting for %s", what)
}

func TestUpActiveAndData(t *testing.T) {
	sgp := newSGP(t)
	n, r := startNode(t, sgp, nil)

	g := sgp.expect(ClassASPSM, TypeASPUP)
	if g.stream != 0 {
		t.Errorf("ASP Up on stream %d", g.stream)
	}
	if id, ok, _ := g.m.Uint32(TagASPIdentifier); !ok || id != 42 {
		t.Errorf("ASP identifier %d %v", id, ok)
	}
	sgp.send(&Message{Class: ClassASPSM, Type: TypeASPUPAck}, 0)
	g = sgp.expect(ClassASPTM, TypeASPAC)
	if tm, _, _ := g.m.Uint32(TagTrafficMode); TrafficMode(tm) != Override {
		t.Errorf("traffic mode %d", tm)
	}
	if rc, _ := g.m.Uint32s(TagRoutingContext); len(rc) != 1 || rc[0] != 7 {
		t.Errorf("routing context %v", rc)
	}
	if n.Available(farPC) {
		t.Fatal("available before ASP Active Ack")
	}
	sgp.send(&Message{Class: ClassASPTM, Type: TypeASPACAck, Params: g.m.Params}, 0)

	// RFC 4666 §4.5.3 — audit of the configured destination.
	g = sgp.expect(ClassSSNM, TypeDAUD)
	if aff, _ := g.m.AffectedList(); len(aff) != 1 || aff[0] != (Affected{PC: farPC}) {
		t.Errorf("DAUD for %v", aff)
	}
	waitFor(t, "resume", func() bool { return r.has(EventResume, farPC) })

	// Our DATA: routing context, protocol data, a stream other than 0 chosen by SLS.
	if err := n.Send(farPC, 5, 6, []byte{0x16, 0x00, 0x01}); err != nil {
		t.Fatal(err)
	}
	g = sgp.expect(ClassTransfer, TypeDATA)
	if g.stream != 1+6%3 {
		t.Errorf("DATA on stream %d", g.stream)
	}
	if rc, _ := g.m.Uint32s(TagRoutingContext); len(rc) != 1 || rc[0] != 7 {
		t.Errorf("DATA routing context %v", rc)
	}
	v, _ := g.m.Get(TagProtocolData)
	pd, _ := DecodeProtocolData(v)
	if pd.OPC != ourPC || pd.DPC != farPC || pd.SI != 5 || pd.NI != 2 || pd.SLS != 6 || string(pd.Data) != "\x16\x00\x01" {
		t.Errorf("protocol data %+v", pd)
	}

	// DATA from the SGP reaches the user.
	in := ProtocolData{OPC: farPC, DPC: ourPC, SI: 5, NI: 2, SLS: 3, Data: []byte{0x03, 0x00, 0x10}}
	sgp.send((&Message{Class: ClassTransfer, Type: TypeDATA}).AddUint32(TagRoutingContext, 7).Add(TagProtocolData, in.Encode()), 1)
	select {
	case <-r.ch:
	case <-time.After(3 * time.Second):
		t.Fatal("no transfer indication")
	}
	r.mu.Lock()
	if len(r.transfer) != 1 || r.transfer[0].OPC != farPC || string(r.transfer[0].Data) != "\x03\x00\x10" {
		t.Errorf("transfer %+v", r.transfer)
	}
	r.mu.Unlock()

	// BEAT is answered with its data unchanged (RFC 4666 §3.5.6).
	sgp.send((&Message{Class: ClassASPSM, Type: TypeBEAT}).Add(TagHeartbeatData, []byte("abc")), 0)
	g = sgp.expect(ClassASPSM, TypeBEATAck)
	if d, _ := g.m.Get(TagHeartbeatData); string(d) != "abc" {
		t.Errorf("heartbeat data %q", d)
	}

	st := n.Status()
	if st.Links[0].State != "active" || st.Links[0].DataIn != 1 || st.Links[0].DataOut != 1 || !st.Destinations[0].Available {
		t.Errorf("status %+v", st)
	}
}

func TestErrorsSent(t *testing.T) {
	sgp := newSGP(t)
	_, _ = startNode(t, sgp, nil)
	sgp.bringUp()
	sgp.expect(ClassSSNM, TypeDAUD)

	check := func(code ErrorCode) got {
		t.Helper()
		g := sgp.expect(ClassMGMT, TypeERR)
		if c, _, _ := g.m.Uint32(TagErrorCode); ErrorCode(c) != code {
			t.Fatalf("error code %s, want %s", ErrorCode(c), code)
		}
		return g
	}
	// RFC 4666 §3.8.1 — unsupported class: the first 40 octets in the diagnostic.
	long := make([]byte, 60)
	long[0], long[2], long[3], long[7] = 1, 5, 1, 60
	sgp.sendRaw(long, 0)
	g := check(ErrUnsupportedClass)
	if d, _ := g.m.Get(TagDiagnostic); len(d) != diagLen {
		t.Errorf("diagnostic of %d octets", len(d))
	}
	// DATA on stream 0.
	pd := ProtocolData{OPC: farPC, DPC: ourPC, SI: 5}
	sgp.send((&Message{Class: ClassTransfer, Type: TypeDATA}).Add(TagProtocolData, pd.Encode()), 0)
	check(ErrInvalidStream)
	// A routing context that is not ours.
	sgp.send((&Message{Class: ClassTransfer, Type: TypeDATA}).AddUint32(TagRoutingContext, 9).Add(TagProtocolData, pd.Encode()), 1)
	g = check(ErrInvalidRoutingContext)
	if rc, _ := g.m.Uint32s(TagRoutingContext); len(rc) != 1 || rc[0] != 9 {
		t.Errorf("routing context in Error %v", rc)
	}
	// Bad version.
	sgp.sendRaw(unhex(t, "02000401"+"00000008"), 0)
	check(ErrInvalidVersion)
	// No Error in answer to an Error.
	sgp.send((&Message{Class: ClassMGMT, Type: TypeERR}).AddUint32(TagErrorCode, 99).Add(TagParameter(0x0300), []byte{1}), 0)
	sgp.quiet(200 * time.Millisecond)
}

// TagParameter makes an arbitrary tag for tests.
func TagParameter(v uint16) Tag { return Tag(v) }

func TestDestinationState(t *testing.T) {
	sgp := newSGP(t)
	n, r := startNode(t, sgp, func(c *Config) { c.Destinations = []PointCode{farPC, farPC2} })
	sgp.bringUp()
	sgp.expect(ClassSSNM, TypeDAUD)
	sgp.expect(ClassSSNM, TypeDAUD)
	waitFor(t, "available", func() bool { return n.Available(farPC) && n.Available(farPC2) })

	duna := func(typ uint8, a Affected) {
		sgp.send((&Message{Class: ClassSSNM, Type: typ}).AddUint32(TagRoutingContext, 7).Add(TagAffectedPointCode, EncodeAffected(a)), 1)
	}
	duna(TypeDUNA, Affected{PC: farPC})
	waitFor(t, "pause", func() bool { return r.has(EventPause, farPC) })
	if err := n.Send(farPC, 5, 0, []byte{1}); err == nil {
		t.Fatal("sent to an unavailable destination")
	}
	if !n.Available(farPC2) {
		t.Fatal("other destination affected")
	}
	// A wider DUNA (the 8 codes of farPC's area: mask 3), then DAVA for one.
	duna(TypeDUNA, Affected{Mask: 3, PC: farPC})
	waitFor(t, "pause 2", func() bool { return r.has(EventPause, farPC2) })
	duna(TypeDAVA, Affected{PC: farPC2})
	waitFor(t, "resume 2", func() bool { return n.Available(farPC2) })
	if n.Available(farPC) {
		t.Fatal("DAVA for one code freed another")
	}
	duna(TypeDRST, Affected{PC: farPC})
	waitFor(t, "restricted is usable", func() bool { return n.Available(farPC) })

	// DUPU and SCON are reported.
	sgp.send((&Message{Class: ClassSSNM, Type: TypeDUPU}).Add(TagAffectedPointCode, EncodeAffected(Affected{PC: farPC})).Add(TagUserCause, []byte{0, 1, 0, 5}), 1)
	waitFor(t, "user part", func() bool { return r.has(EventUserPart, farPC) })
	sgp.send((&Message{Class: ClassSSNM, Type: TypeSCON}).Add(TagAffectedPointCode, EncodeAffected(Affected{PC: farPC})).Add(TagCongestion, []byte{0, 0, 0, 2}), 1)
	waitFor(t, "congestion", func() bool { return r.has(EventCongestion, farPC) })
	if st := n.Status(); st.Destinations[0].UserPartUnavailable == "" || len(st.Links[0].Congested) != 1 {
		t.Errorf("status %+v", st)
	}

	// Losing the association makes everything unavailable, and it comes back.
	sgp.drop()
	waitFor(t, "pause on loss", func() bool { return !n.Available(farPC2) })
	sgp.bringUp()
	waitFor(t, "back", func() bool { return n.Available(farPC) && n.Available(farPC2) })
}

func TestOverrideStandby(t *testing.T) {
	sgp := newSGP(t)
	n, _ := startNode(t, sgp, nil)
	sgp.bringUp()
	sgp.expect(ClassSSNM, TypeDAUD)
	waitFor(t, "active", func() bool { return n.Available(farPC) })

	// RFC 4666 §4.3.4.3 — another ASP takes over: we are inactive.
	status := func(typ, info uint16) *Message {
		return (&Message{Class: ClassMGMT, Type: TypeNTFY}).AddUint32(TagStatus, uint32(typ)<<16|uint32(info))
	}
	sgp.send(status(StatusOther, OtherAlternateASPActive), 0)
	waitFor(t, "standby", func() bool { return n.Status().Links[0].Standby && !n.Available(farPC) })
	// DATA while inactive is dropped without an Error.
	pd := ProtocolData{OPC: farPC, DPC: ourPC, SI: 5}
	sgp.send((&Message{Class: ClassTransfer, Type: TypeDATA}).Add(TagProtocolData, pd.Encode()), 1)
	sgp.quiet(100 * time.Millisecond)
	// The other ASP went away: we take the traffic back.
	sgp.send(status(StatusASStateChange, ASPending), 0)
	g := sgp.expect(ClassASPTM, TypeASPAC)
	sgp.send(&Message{Class: ClassASPTM, Type: TypeASPACAck, Params: g.m.Params}, 0)
	waitFor(t, "active again", func() bool { return n.Available(farPC) })
}

func TestRetransmitAndRefusal(t *testing.T) {
	sgp := newSGP(t)
	_, _ = startNode(t, sgp, nil)
	// RFC 4666 §4.3.4.1 — no answer within T(ack): ASP Up again.
	sgp.expect(ClassASPSM, TypeASPUP)
	start := time.Now()
	sgp.expect(ClassASPSM, TypeASPUP)
	if d := time.Since(start); d < 200*time.Millisecond {
		t.Errorf("resent after %s", d)
	}
	// An Error refusing it: the next try waits for the reconnect time.
	sgp.send((&Message{Class: ClassMGMT, Type: TypeERR}).AddUint32(TagErrorCode, uint32(ErrManagementBlocking)), 0)
	sgp.expect(ClassASPSM, TypeASPUP)
}

func TestShutdown(t *testing.T) {
	sgp := newSGP(t)
	r := &recorder{ch: make(chan struct{}, 1)}
	n, err := New(Config{
		PointCode: ourPC, Format: ITU, Streams: 2,
		Links:      []LinkConfig{{Name: "a", Remote: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Port: sgp.port, TrafficMode: Loadshare}},
		Timers:     Timers{Ack: time.Second, Connect: time.Second, Reconnect: time.Second},
		OnTransfer: r.onTransfer,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { n.Run(ctx); close(done) }()
	sgp.bringUp()
	waitFor(t, "active", func() bool { return n.Status().Links[0].State == "active" })
	cancel()
	// RFC 4666 §4.9 a).
	sgp.expect(ClassASPTM, TypeASPIA)
	sgp.send(&Message{Class: ClassASPTM, Type: TypeASPIAAck}, 0)
	sgp.expect(ClassASPSM, TypeASPDN)
	sgp.send(&Message{Class: ClassASPSM, Type: TypeASPDNAck}, 0)
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Run did not return")
	}
}

func TestBeatLoss(t *testing.T) {
	sgp := newSGP(t)
	n, _ := startNode(t, sgp, func(c *Config) { c.Timers.Beat = 100 * time.Millisecond })
	sgp.bringUp()
	sgp.expect(ClassSSNM, TypeDAUD)
	sgp.expect(ClassASPSM, TypeBEAT)
	// No answers: after 2*T(beat) the association is dropped and made again.
	waitFor(t, "down", func() bool { return n.Status().Links[0].State == "down" })
	for {
		g := <-sgp.in
		if g.m.Class == ClassASPSM && g.m.Type == TypeASPUP {
			break
		}
	}
}

func TestConfigCheck(t *testing.T) {
	bad := Config{PointCode: 1 << 14, NI: 4, Streams: 1, Links: []LinkConfig{{Name: "x"}, {Name: "x"}}}
	if err := bad.Check(); err == nil {
		t.Fatal("accepted")
	}
}

// RFC 4666 §4.5.2.2 — with two SGs a destination is unavailable only when
// neither can reach it; DATA is spread over the links by SLS.
func TestTwoGateways(t *testing.T) {
	a, b := newSGP(t), newSGP(t)
	lo := []netip.Addr{netip.MustParseAddr("127.0.0.1")}
	n, r := startNode(t, a, func(c *Config) {
		c.Links = append(c.Links, LinkConfig{Name: "stp2", Remote: lo, Port: b.port, RoutingContext: u32(7), TrafficMode: Override})
	})
	for _, s := range []*fakeSGP{a, b} {
		s.bringUp()
		s.expect(ClassSSNM, TypeDAUD)
	}
	waitFor(t, "both active", func() bool {
		st := n.Status()
		return st.Links[0].State == "active" && st.Links[1].State == "active"
	})
	for sls := uint8(0); sls < 4; sls++ {
		if err := n.Send(farPC, 5, sls, []byte{1}); err != nil {
			t.Fatal(err)
		}
	}
	for _, s := range []*fakeSGP{a, b} {
		s.expect(ClassTransfer, TypeDATA)
		s.expect(ClassTransfer, TypeDATA)
	}
	duna := (&Message{Class: ClassSSNM, Type: TypeDUNA}).Add(TagAffectedPointCode, EncodeAffected(Affected{PC: farPC}))
	a.send(duna, 1)
	waitFor(t, "DUNA seen", func() bool { return len(n.Status().Links[0].Unavailable) == 1 })
	if !n.Available(farPC) || r.has(EventPause, farPC) {
		t.Fatal("unavailable while the other gateway reaches it")
	}
	// Everything now goes through the second gateway.
	for sls := uint8(0); sls < 2; sls++ {
		if err := n.Send(farPC, 5, sls, []byte{1}); err != nil {
			t.Fatal(err)
		}
		b.expect(ClassTransfer, TypeDATA)
	}
	b.send(duna, 1)
	waitFor(t, "pause", func() bool { return r.has(EventPause, farPC) })
}

// A Network Appearance from the SGP is checked only when one is configured.
func TestNetworkAppearance(t *testing.T) {
	sgp := newSGP(t)
	_, r := startNode(t, sgp, nil)
	sgp.bringUp()
	sgp.expect(ClassSSNM, TypeDAUD)
	pd := ProtocolData{OPC: farPC, DPC: ourPC, SI: 5, Data: []byte{1}}
	sgp.send((&Message{Class: ClassTransfer, Type: TypeDATA}).AddUint32(TagNetworkAppearance, 3).Add(TagProtocolData, pd.Encode()), 1)
	select {
	case <-r.ch:
	case <-time.After(3 * time.Second):
		t.Fatal("DATA with a network appearance not delivered")
	}

	sgp2 := newSGP(t)
	_, _ = startNode(t, sgp2, func(c *Config) { c.Links[0].NetworkAppearance = u32(4) })
	sgp2.bringUp()
	g := sgp2.expect(ClassSSNM, TypeDAUD)
	if na, ok, _ := g.m.Uint32(TagNetworkAppearance); !ok || na != 4 {
		t.Errorf("DAUD network appearance %d %v", na, ok)
	}
	sgp2.send((&Message{Class: ClassTransfer, Type: TypeDATA}).AddUint32(TagNetworkAppearance, 3).Add(TagProtocolData, pd.Encode()), 1)
	g = sgp2.expect(ClassMGMT, TypeERR)
	if c, _, _ := g.m.Uint32(TagErrorCode); ErrorCode(c) != ErrInvalidNetworkAppear {
		t.Errorf("error %s", ErrorCode(c))
	}
}
