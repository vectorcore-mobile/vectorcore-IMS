package transport

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"vectorcore-ims/internal/sip"
)

func server(t *testing.T, l Limits) (*Server, chan *sip.Message) {
	t.Helper()
	got := make(chan *sip.Message, 10)
	s, err := Listen(netip.MustParseAddrPort("127.0.0.1:0"), l, func(_ Source, m *sip.Message) { got <- m }, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := s.Close(ctx); err != nil {
			t.Error(err)
		}
	})
	return s, got
}

var limits = Limits{MaxMessageBytes: 2000, MaxTCPConnections: 1, TCPIdleTimeout: 300 * time.Millisecond}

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
