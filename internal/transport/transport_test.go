package transport

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"testing"
	"time"

	"vectorcore-ims/internal/sip"
)

type sink struct {
	got       chan *sip.Message
	src       chan Source
	truncated chan *sip.Message
}

func (k sink) HandleSIP(src Source, m *sip.Message) {
	select {
	case k.src <- src:
	default:
	}
	k.got <- m
}
func (k sink) HandleTruncated(_ Source, m *sip.Message) { k.truncated <- m }

func newSink() sink {
	return sink{make(chan *sip.Message, 10), make(chan Source, 10), make(chan *sip.Message, 10)}
}

func server(t *testing.T, l Limits) (*Server, chan *sip.Message) {
	t.Helper()
	k := newSink()
	return serverWith(t, l, k), k.got
}

func serverWith(t *testing.T, l Limits, k sink) *Server {
	t.Helper()
	s, err := Listen(netip.MustParseAddrPort("127.0.0.1:0"), l, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	s.Start(k)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := s.Close(ctx); err != nil {
			t.Error(err)
		}
	})
	return s
}

var limits = Limits{MaxMessageBytes: 2000, MaxTCPConnections: 1, TCPIdleTimeout: 300 * time.Millisecond,
	TCPConnectTimeout: time.Second, TCPWriteTimeout: time.Second, TCPQueue: 4}

func msg(id, body string) string {
	return fmt.Sprintf("OPTIONS sip:a SIP/2.0\r\ni: %s\r\nl: %d\r\n\r\n%s", id, len(body), body)
}

func expect(t *testing.T, ch chan *sip.Message, id, body string) {
	t.Helper()
	select {
	case m := <-ch:
		if m.Get("Call-ID") != id || string(m.Body) != body {
			t.Fatalf("got %q %q", m.Get("Call-ID"), m.Body)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("message %s not received", id)
	}
}

func TestUDPTruncated(t *testing.T) {
	k := newSink()
	s := serverWith(t, limits, k)
	_, _ = dial(t, "udp", s).Write([]byte("OPTIONS sip:a SIP/2.0\r\ni: cut\r\nl: 9\r\n\r\nabc"))
	expect(t, k.truncated, "cut", "")
}

// A request opens a connection; the answer comes back on the same one.
func TestTCPSendAndReply(t *testing.T) {
	ka, kb := newSink(), newSink()
	a, b := serverWith(t, limits, ka), serverWith(t, limits, kb)
	a.Send(Dest{Network: "tcp", Addr: b.Addr()}, []byte(msg("req", "")), func(err error) { t.Error(err) })
	expect(t, kb.got, "req", "")
	src := <-kb.src
	b.Send(Dest{Network: "tcp", Addr: netip.MustParseAddrPort("127.0.0.1:1"), Conn: src.Conn}, []byte(msg("rsp", "")), func(err error) { t.Error(err) })
	expect(t, ka.got, "rsp", "")
	a.Send(Dest{Network: "tcp", Addr: b.Addr()}, []byte(msg("again", "")), func(err error) { t.Error(err) })
	expect(t, kb.got, "again", "")
	if n := b.Counters.TCPOpen.Load(); n != 1 {
		t.Fatalf("%d connections, want 1", n)
	}
}

func TestTCPSendFailures(t *testing.T) {
	s, _ := server(t, limits)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := netip.MustParseAddrPort(l.Addr().String())
	l.Close()
	errs := make(chan error, 1)
	s.Send(Dest{Network: "tcp", Addr: addr}, []byte("x"), func(err error) { errs <- err })
	if err := <-errs; !errors.Is(err, syscall.ECONNREFUSED) {
		t.Fatal(err)
	}
}

func dial(t *testing.T, network string, s *Server) net.Conn {
	t.Helper()
	c, err := net.Dial(network, s.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func closed(c net.Conn) bool {
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, err := c.Read(make([]byte, 1))
	ne, ok := err.(net.Error)
	return err != nil && !(ok && ne.Timeout())
}

func TestUDP(t *testing.T) {
	s, got := server(t, limits)
	c := dial(t, "udp", s)
	for _, p := range []string{"\r\n\r\n", strings.Repeat("x", 3000), msg("u", "body")} {
		_, _ = c.Write([]byte(p))
	}
	expect(t, got, "u", "body")
	if n := s.Counters.ParseErrors.Load(); n != 1 {
		t.Fatalf("parse errors %d, want 1", n)
	}
}

func TestTCPFraming(t *testing.T) {
	s, got := server(t, limits)
	c := dial(t, "tcp", s)
	stream := "\r\n\r\n" + msg("1", "abc") + msg("2", "") + msg("3", "xyz")
	for i := 0; i < len(stream); i += 7 {
		_, _ = c.Write([]byte(stream[i:min(i+7, len(stream))]))
	}
	expect(t, got, "1", "abc")
	expect(t, got, "2", "")
	expect(t, got, "3", "xyz")
	if !closed(c) {
		t.Fatal("idle connection stayed open")
	}
}

func TestTCPClosesBadStreams(t *testing.T) {
	for name, in := range map[string]string{
		"garbage":   "hello\r\n\r\n",
		"no length": "OPTIONS sip:a SIP/2.0\r\nTo: x\r\n\r\n",
		"too large": "OPTIONS sip:a SIP/2.0\r\nl: 5000\r\n\r\n",
		"endless":   strings.Repeat("y", 5000),
	} {
		t.Run(name, func(t *testing.T) {
			s, _ := server(t, limits)
			c := dial(t, "tcp", s)
			_, _ = c.Write([]byte(in))
			if !closed(c) || s.Counters.ParseErrors.Load() != 1 {
				t.Fatal("bad stream was not refused")
			}
		})
	}
}

func TestTCPConnectionLimit(t *testing.T) {
	s, got := server(t, limits)
	first := dial(t, "tcp", s)
	_, _ = first.Write([]byte(msg("a", "")))
	expect(t, got, "a", "")
	if !closed(dial(t, "tcp", s)) || s.Counters.TCPRefused.Load() != 1 {
		t.Fatal("second connection was not refused")
	}
}

// Extra ports: served with their own local address, and used to send from.
func TestExtraPorts(t *testing.T) {
	free := func() uint16 {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		return uint16(l.Addr().(*net.TCPAddr).Port)
	}
	lim := Limits{MaxMessageBytes: 4096, MaxTCPConnections: 10, TCPIdleTimeout: time.Minute, TCPConnectTimeout: time.Second, TCPWriteTimeout: time.Second, TCPQueue: 4}
	a, err := Listen(netip.MustParseAddrPort("127.0.0.1:0"), lim, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	ps, pc := free(), free()
	if err := a.Extra([]uint16{ps}, []uint16{pc}); err != nil {
		t.Fatal(err)
	}
	a.Start(newSink())
	defer a.Close(t.Context())
	got := make(chan Source, 9)
	b, err := Listen(netip.MustParseAddrPort("127.0.0.1:0"), lim, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	b.Start(sourceSink(got))
	defer b.Close(t.Context())
	for _, n := range []string{"udp", "tcp"} {
		a.Send(Dest{Network: n, Addr: b.Addr(), From: pc}, []byte(msg("x", "")), func(err error) { t.Error(err) })
		if s := <-got; s.Remote.Port() != pc || s.Network != n {
			t.Errorf("%s from %v, want port %d", n, s.Remote, pc)
		}
	}
	a.Send(Dest{Network: "tcp", Addr: b.Addr()}, []byte(msg("x", "")), func(err error) { t.Error(err) })
	if s := <-got; s.Remote.Port() == pc {
		t.Error("main port shares the protected connection")
	}
	failed := make(chan error, 1)
	a.Send(Dest{Network: "udp", Addr: b.Addr(), From: 1}, []byte("x"), func(err error) { failed <- err })
	if <-failed == nil {
		t.Error("unknown port used")
	}
}

type sourceSink chan Source

func (s sourceSink) HandleSIP(src Source, _ *sip.Message)       { s <- src }
func (s sourceSink) HandleTruncated(src Source, _ *sip.Message) { s <- src }

// A connection we open starts from a random local port, never from the main
// SIP port. A peer that opens its own connections from its SIP port to ours can
// then always connect, even while our connection to it is open: the two
// connections differ in our port.
func TestTCPDialsFromRandomPort(t *testing.T) {
	ka, kb := newSink(), newSink()
	a, b := serverWith(t, limits, ka), serverWith(t, limits, kb)
	a.Send(Dest{Network: "tcp", Addr: b.Addr()}, []byte(msg("req", "")), func(err error) { t.Error(err) })
	expect(t, kb.got, "req", "")
	if src := <-kb.src; src.Remote.Port() == a.Addr().Port() {
		t.Errorf("connection came from the main SIP port %d", src.Remote.Port())
	}
}
