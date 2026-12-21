package h248

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ishidawataru/sctp"
)

// pipe is one end of an in-memory association.
type pipe struct {
	in, out chan []byte
	addr    netip.Addr
	once    *sync.Once
	done    chan struct{}
}

func pipes(addr netip.Addr) (*pipe, *pipe) {
	a, b := make(chan []byte, 64), make(chan []byte, 64)
	done, once := make(chan struct{}), &sync.Once{}
	return &pipe{in: a, out: b, addr: addr, done: done, once: once}, &pipe{in: b, out: a, addr: addr, done: done, once: once}
}

func (p *pipe) read(b []byte) (int, uint16, error) {
	select {
	case m := <-p.in:
		return copy(b, m), 0, nil
	case <-p.done:
		return 0, 0, io.EOF
	}
}

func (p *pipe) write(b []byte, _ uint16) error {
	select {
	case <-p.done:
		return io.EOF
	case p.out <- b:
		return nil
	}
}

func (p *pipe) remote() []netip.Addr { return []netip.Addr{p.addr} }
func (p *pipe) close() error {
	p.once.Do(func() { close(p.done) })
	return nil
}

type fakeListener struct{ ch chan conn }

func (l *fakeListener) accept() (conn, error) {
	c, ok := <-l.ch
	if !ok {
		return nil, io.EOF
	}
	return c, nil
}
func (l *fakeListener) close() error { defer func() { recover() }(); close(l.ch); return nil }

// mg is the gateway's end in a test.
type mg struct {
	t *testing.T
	p *pipe
}

func (m *mg) next() *Message {
	m.t.Helper()
	select {
	case b := <-m.p.in:
		msg, err := Parse(b)
		if err != nil {
			m.t.Fatalf("controller sent %q: %v", b, err)
		}
		return msg
	case <-time.After(2 * time.Second):
		m.t.Fatal("controller sent nothing")
	}
	return nil
}

func (m *mg) quiet(d time.Duration) {
	m.t.Helper()
	select {
	case b := <-m.p.in:
		m.t.Fatalf("unexpected %s", b)
	case <-time.After(d):
	}
}

func (m *mg) send(s string) { m.p.out <- []byte(s) }

func fastTimers() Timers {
	ms := time.Millisecond
	return Timers{Retransmit: 40 * ms, RetransmitLong: 80 * ms, Max: 300 * ms, Pending: 120 * ms, PendingLimit: 2,
		ReplyPending: 60 * ms, Long: 400 * ms}
}

var mgAddr = netip.MustParseAddr("192.0.2.10")

type rig struct {
	c      *Controller
	l      *fakeListener
	events chan Event
	calls  atomic.Int32
	block  chan struct{} // handler waits on it when not nil
}

func newRig(t *testing.T) *rig { t.Helper(); return newRigTimers(t, fastTimers()) }

func newRigTimers(t *testing.T, timers Timers) *rig {
	t.Helper()
	r := &rig{l: &fakeListener{ch: make(chan conn, 4)}, events: make(chan Event, 64)}
	c, err := New(Config{MID: "<mgcf.example>", Version: 2, Listen: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Port: TextPort, Streams: 1, Profiles: []string{"threegimscsiw/7"},
		Gateways: []GatewayConfig{{Name: "mgw1", Addrs: []netip.Addr{mgAddr}}}, Timers: timers,
		Handler: func(ctx context.Context, gw *Gateway, req *Transaction) ([]*Action, *Error) {
			r.calls.Add(1)
			if r.block != nil {
				select {
				case <-r.block:
				case <-ctx.Done():
					return nil, &Error{Code: 500}
				}
			}
			if req.Actions[0].Commands[0].Type.Is("Notify") {
				return []*Action{{Context: req.Actions[0].Context, Commands: []*Command{{Type: NotifyToken, Terms: req.Actions[0].Commands[0].Terms}}}}, nil
			}
			return nil, &Error{Code: 501, Text: "Not Implemented"}
		},
		OnEvent: func(e Event) { r.events <- e }})
	if err != nil {
		t.Fatal(err)
	}
	r.c = c
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = c.serve(ctx, r.l); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	return r
}

func (r *rig) connect(t *testing.T, addr netip.Addr) *mg {
	t.Helper()
	ours, theirs := pipes(addr)
	r.l.ch <- ours
	return &mg{t: t, p: theirs}
}

// register is the gateway registering (TS 29.232 §14.1.4) and our reply.
func (m *mg) register() {
	m.t.Helper()
	m.send(`!/1 [192.0.2.10]:2944 T=1000{C=-{SC=ROOT{SV{MT=RS,RE="901 Cold Boot",V=2,PF=threegimscsiw/7}}}}`)
	if rep := m.next(); rep.Version != 1 || rep.Transactions[0].Error != nil {
		m.t.Fatalf("%+v", rep)
	}
}

func (r *rig) waitEvent(t *testing.T, k EventKind) Event {
	t.Helper()
	for {
		select {
		case e := <-r.events:
			if e.Kind == k {
				return e
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("no event %d", k)
		}
	}
}

func TestRequestReply(t *testing.T) {
	r := newRig(t)
	gw := r.c.Gateway("mgw1")
	if _, err := gw.Request(context.Background(), []*Action{{Context: NullContext, Commands: []*Command{{Type: AuditValueToken, Terms: []string{"ROOT"}}}}}); !errors.Is(err, ErrNotConnected) {
		t.Fatal(err)
	}
	m := r.connect(t, mgAddr)
	r.waitEvent(t, EventUp)
	if _, err := gw.Request(context.Background(), []*Action{{Context: NullContext, Commands: []*Command{{Type: AuditValueToken, Terms: []string{"ROOT"}}}}}); !errors.Is(err, ErrNotRegistered) {
		t.Fatal(err)
	}
	m.register()
	type res struct {
		t   *Transaction
		err error
	}
	got := make(chan res, 1)
	go func() {
		tr, err := gw.Request(context.Background(), []*Action{{Context: Choose, Commands: []*Command{{Type: AddToken, Terms: []string{"$"}}}}})
		got <- res{tr, err}
	}()
	req := m.next()
	tr := req.Transactions[0]
	if req.Version != 2 || req.MID != "<mgcf.example>" || tr.Kind != Request || tr.ID == 0 || tr.Actions[0].Context != Choose {
		t.Fatalf("%+v %+v", req, tr)
	}
	// No answer: repeated after Retransmit, with the same id.
	if again := m.next(); again.Transactions[0].ID != tr.ID {
		t.Fatal("repeat with another id")
	}
	// A Pending, then the reply. A Pending after the reply is ignored.
	m.send("!/2 [192.0.2.10]:2944 PN=" + itoa(tr.ID) + "{}")
	m.send("!/2 [192.0.2.10]:2944 P=" + itoa(tr.ID) + "{C=5{A=t1}}")
	m.send("!/2 [192.0.2.10]:2944 PN=" + itoa(tr.ID) + "{}")
	x := <-got
	if x.err != nil || x.t.Actions[0].Context != 5 {
		t.Fatalf("%+v %v", x.t, x.err)
	}
	if st := gw.Status(); !st.Connected || st.MID != "[192.0.2.10]:2944" || st.Waiting != 0 {
		t.Fatalf("%+v", st)
	}
	// A transaction error comes back as the error.
	go func() {
		tr, err := gw.Request(context.Background(), []*Action{{Context: 5, Commands: []*Command{{Type: SubtractToken, Terms: []string{"t1"}}}}})
		got <- res{tr, err}
	}()
	id := m.next().Transactions[0].ID
	m.send("!/2 [192.0.2.10]:2944 P=" + itoa(id) + "{ER=411{\"The transaction refers to an unknown ContextId\"}}")
	x = <-got
	var e *Error
	if !errors.As(x.err, &e) || e.Code != 411 || x.t == nil {
		t.Fatalf("%+v %v", x.t, x.err)
	}
}

func itoa(v uint32) string { return strings.TrimSpace(ContextID(v).String()) }

func TestRequestFails(t *testing.T) {
	r := newRig(t)
	gw := r.c.Gateway("mgw1")
	m := r.connect(t, mgAddr)
	r.waitEvent(t, EventUp)
	m.register()
	act := []*Action{{Context: 7, Commands: []*Command{{Type: ModifyToken, Terms: []string{"t1"}}}}}
	// Nothing heard for Max: T-MAX.
	start := time.Now()
	if _, err := gw.Request(context.Background(), act); !errors.Is(err, ErrTimeout) {
		t.Fatal(err)
	}
	if d := time.Since(start); d < 300*time.Millisecond || d > time.Second {
		t.Fatalf("gave up after %s", d)
	}
	for len(m.p.in) > 0 {
		<-m.p.in
	}
	// Pendings beyond the limit.
	done := make(chan error, 1)
	go func() { _, err := gw.Request(context.Background(), act); done <- err }()
	id := itoa(m.next().Transactions[0].ID)
	for i := 0; i < 3; i++ {
		m.send("!/2 mg PN=" + id + "{}")
	}
	if err := <-done; !errors.Is(err, ErrPendingLimit) {
		t.Fatal(err)
	}
	// The association ends while waiting.
	go func() { _, err := gw.Request(context.Background(), act); done <- err }()
	m.next()
	_ = m.p.close()
	if err := <-done; !errors.Is(err, ErrDown) {
		t.Fatal(err)
	}
	r.waitEvent(t, EventDown)
	if gw.Status().Connected || gw.Counters.Failed.Load() != 3 {
		t.Fatalf("%+v %d", gw.Status(), gw.Counters.Failed.Load())
	}
}

func TestGatewayRequests(t *testing.T) {
	r := newRig(t)
	m := r.connect(t, mgAddr)
	r.waitEvent(t, EventUp)
	m.register()
	notify := "!/2 [192.0.2.10]:2944 T=17{C=-{N=TDM/1/1{OE=1{g/sc}}}}"
	m.send(notify)
	rep := m.next().Transactions[0]
	if rep.Kind != Reply || rep.ID != 17 || !rep.Actions[0].Commands[0].Type.Is("Notify") {
		t.Fatalf("%+v", rep)
	}
	// Annex D.1.1 — repeated: the same reply, not run again.
	m.send(notify)
	if again := m.next().Transactions[0]; again.ID != 17 {
		t.Fatalf("%+v", again)
	}
	if r.calls.Load() != 1 {
		t.Fatalf("handler ran %d times", r.calls.Load())
	}
	// After LONG-TIMER it is forgotten and would run again.
	time.Sleep(450 * time.Millisecond)
	m.send(notify)
	m.next()
	if r.calls.Load() != 2 {
		t.Fatalf("handler ran %d times", r.calls.Load())
	}
	// A slow answer: Pending at ReplyPending, and for a repeat while running.
	r.block = make(chan struct{})
	m.send("!/2 mg T=18{C=-{N=a{OE=1{g/sc}}}}")
	if p := m.next().Transactions[0]; p.Kind != Pending || p.ID != 18 {
		t.Fatalf("%+v", p)
	}
	m.send("!/2 mg T=18{C=-{N=a{OE=1{g/sc}}}}")
	if p := m.next().Transactions[0]; p.Kind != Pending {
		t.Fatalf("%+v", p)
	}
	close(r.block)
	for {
		if t2 := m.next().Transactions[0]; t2.Kind == Reply {
			break
		}
	}
	r.block = nil
	// A command we do not answer, and a message we cannot read (§8.2.2: 403
	// with transaction id 0).
	m.send("!/2 mg T=19{C=-{MF=a}}")
	if rep := m.next().Transactions[0]; rep.Error == nil || rep.Error.Code != 501 {
		t.Fatalf("%+v", rep)
	}
	m.send("!/2 mg T=20{C=-{")
	if rep := m.next().Transactions[0]; rep.ID != 0 || rep.Error.Code != 403 {
		t.Fatalf("%+v", rep)
	}
	// Ignored: an acknowledgement (H.248.4 §6) and a reply to nothing.
	m.send("!/2 mg K{1-3}")
	m.send("!/2 mg P=999{C=-{N=a}}")
	m.quiet(100 * time.Millisecond)
	if gw := r.c.Gateway("mgw1"); gw.Counters.Received.Load() != 7 || gw.Counters.Repeated.Load() != 2 || gw.Counters.Bad.Load() != 1 {
		t.Fatalf("%d %d %d", gw.Counters.Received.Load(), gw.Counters.Repeated.Load(), gw.Counters.Bad.Load())
	}
}

func TestAssociations(t *testing.T) {
	r := newRig(t)
	// An unknown address is refused.
	stranger := r.connect(t, netip.MustParseAddr("198.51.100.1"))
	r.waitEvent(t, EventRejected)
	select {
	case <-stranger.p.done:
	case <-time.After(time.Second):
		t.Fatal("not closed")
	}
	// A second association from the gateway replaces the first.
	first := r.connect(t, mgAddr)
	r.waitEvent(t, EventUp)
	r.connect(t, mgAddr)
	r.waitEvent(t, EventDown)
	r.waitEvent(t, EventUp)
	select {
	case <-first.p.done:
	case <-time.After(time.Second):
		t.Fatal("first association still open")
	}
	if !r.c.Gateway("mgw1").Status().Connected || r.c.Gateway("x") != nil {
		t.Fatal("status")
	}
}

func TestConfigCheck(t *testing.T) {
	good := Config{MID: "<mgcf.example>", Version: 2, Listen: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Port: TextPort, Streams: 1, Profiles: []string{"threegimscsiw/7"},
		Gateways: []GatewayConfig{{Name: "a", Addrs: []netip.Addr{mgAddr}}}, Timers: fastTimers(),
		Handler: func(context.Context, *Gateway, *Transaction) ([]*Action, *Error) { return nil, nil }}
	if _, err := New(good); err != nil {
		t.Fatal(err)
	}
	for name, f := range map[string]func(*Config){
		"mid":      func(c *Config) { c.MID = "a b" },
		"version":  func(c *Config) { c.Version = 0 },
		"listen":   func(c *Config) { c.Listen = nil },
		"handler":  func(c *Config) { c.Handler = nil },
		"long":     func(c *Config) { c.Timers.Long = c.Timers.Max },
		"order":    func(c *Config) { c.Timers.RetransmitLong = c.Timers.Retransmit / 2 },
		"limit":    func(c *Config) { c.Timers.PendingLimit = 0 },
		"zero":     func(c *Config) { c.Timers.ReplyPending = 0 },
		"same gw":  func(c *Config) { c.Gateways = append(c.Gateways, c.Gateways[0]) },
		"no addrs": func(c *Config) { c.Gateways = []GatewayConfig{{Name: "b"}} },
	} {
		c := good
		f(&c)
		if _, err := New(c); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// Over a real SCTP association on loopback: PPID 7 both ways.
func TestSCTP(t *testing.T) {
	lo := netip.MustParseAddr("127.0.0.1")
	got := make(chan *Transaction, 1)
	c, err := New(Config{MID: "[127.0.0.1]:29440", Version: 2, Listen: []netip.Addr{lo}, Port: 29440, Streams: 1, Profiles: []string{"threegimscsiw/7"},
		Gateways: []GatewayConfig{{Name: "lo", Addrs: []netip.Addr{lo}}}, Timers: fastTimers(),
		Handler: func(_ context.Context, _ *Gateway, req *Transaction) ([]*Action, *Error) {
			got <- req
			return []*Action{{Context: NullContext, Commands: []*Command{{Type: NotifyToken, Terms: []string{"a"}}}}}, nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- c.Run(ctx) }()
	defer func() { cancel(); <-done }()
	var cn *sctp.SCTPConn
	for i := 0; i < 50; i++ {
		cn, err = sctp.DialSCTP("sctp", nil, &sctp.SCTPAddr{IPAddrs: []net.IPAddr{{IP: lo.AsSlice()}}, Port: 29440})
		if err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer cn.Close()
	if err := cn.SubscribeEvents(sctp.SCTP_EVENT_DATA_IO); err != nil {
		t.Fatal(err)
	}
	// Registration (H.248.1 §11.3: a version 1 message), then a Notify.
	buf := make([]byte, 4096)
	if _, err := cn.SCTPWrite([]byte(`!/1 [127.0.0.1]:2944 T=1{C=-{SC=ROOT{SV{MT=RS,RE="901",V=2,PF=threegimscsiw/7}}}}`), &sctp.SndRcvInfo{PPID: PPID}); err != nil {
		t.Fatal(err)
	}
	if n, _, err := cn.SCTPRead(buf); err != nil || !strings.HasPrefix(string(buf[:n]), "MEGACO/1 ") {
		t.Fatalf("%q %v", buf[:n], err)
	}
	if _, err := cn.SCTPWrite([]byte(`!/2 [127.0.0.1]:2944 T=2{C=-{N=a{OE=1{g/sc}}}}`), &sctp.SndRcvInfo{PPID: PPID}); err != nil {
		t.Fatal(err)
	}
	if req := <-got; req.ID != 2 {
		t.Fatalf("%+v", req)
	}
	n, info, err := cn.SCTPRead(buf)
	if err != nil {
		t.Fatal(err)
	}
	m, err := Parse(buf[:n])
	if err != nil || m.Transactions[0].Kind != Reply || info == nil || info.PPID != PPID {
		t.Fatalf("%q %v %+v", buf[:n], err, info)
	}
	// And a request from us.
	res := make(chan error, 1)
	go func() {
		_, err := c.Gateway("lo").Request(context.Background(), []*Action{{Context: NullContext, Commands: []*Command{{Type: AuditValueToken, Terms: []string{"ROOT"}, Desc: []*Node{{Name: AuditToken.Long, HasBody: true}}}}}})
		res <- err
	}()
	n, _, err = cn.SCTPRead(buf)
	if err != nil {
		t.Fatal(err)
	}
	m, err = Parse(buf[:n])
	if err != nil {
		t.Fatal(err)
	}
	reply := `!/2 [127.0.0.1]:2944 P=` + itoa(m.Transactions[0].ID) + `{C=-{AV=ROOT}}`
	if _, err := cn.SCTPWrite([]byte(reply), &sctp.SndRcvInfo{PPID: PPID}); err != nil {
		t.Fatal(err)
	}
	if err := <-res; err != nil {
		t.Fatal(err)
	}
}
