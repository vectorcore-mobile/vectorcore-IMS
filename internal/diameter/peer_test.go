package diameter

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ishidawataru/sctp"

	"vectorcore-ims/internal/diameter/codec"
)

const testApp = 16777236

func testConfig(addr, local, remote string) Config {
	return Config{
		Name: local, Address: addr, Transport: TransportTCP,
		LocalFQDN: local, LocalRealm: "example.net", ProductName: "test", PeerFQDN: remote,
		VendorID: 10415, AppIDs: []uint32{testApp},
		DialTimeout: time.Second, CapabilityTimeout: time.Second, DisconnectTimeout: time.Second,
		ReconnectInterval: 20 * time.Millisecond, WatchdogInterval: 30 * time.Second,
		MaxMessageBytes: 4096, QueueLength: 8,
	}
}

func newPeer(t *testing.T, c Config, h RequestHandler) *Peer {
	t.Helper()
	p, err := NewPeer(c, h, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func waitState(t *testing.T, p *Peer, want State) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(2 * time.Millisecond) {
		if p.Status().State == want.String() {
			return
		}
	}
	t.Fatalf("state %s, want %s", p.Status().State, want)
}

func listen(t *testing.T, transport string) net.Listener {
	t.Helper()
	l, err := Listen(transport, "127.0.0.1:0")
	if err != nil {
		if transport == TransportSCTP {
			t.Skipf("SCTP not available here: %v", err)
		}
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l
}

func start(t *testing.T, p *Peer) (stop func()) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { p.Start(ctx); close(done) }()
	stop = func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("peer did not stop")
		}
	}
	t.Cleanup(stop)
	return stop
}

func aar() *codec.Message { return codec.NewRequest(265, testApp).Build() }

func TestRequestAnswerAndDisconnect(t *testing.T) {
	for _, tr := range []string{TransportTCP, TransportSCTP} {
		t.Run(tr, func(t *testing.T) {
			l := listen(t, tr)
			sc := testConfig("unused:1", "server", "client")
			var srv *Peer
			srv = newPeer(t, sc, func(r *codec.Message) *codec.Message { return srv.answer(r, codec.DiameterSuccess).Build() })
			ended := make(chan struct{})
			go func() {
				if c, err := l.Accept(); err == nil {
					_ = srv.RunInbound(context.Background(), c)
				}
				close(ended)
			}()
			cc := testConfig(l.Addr().String(), "client", "server")
			cc.Transport = tr
			p := newPeer(t, cc, nil)
			stop := start(t, p)
			waitState(t, p, StateOpen)
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			for i := 0; i < 300; i++ {
				req := aar()
				ans, err := p.Request(ctx, req)
				if err != nil {
					t.Fatal(err)
				}
				if ans.Header.EndToEnd != req.Header.EndToEnd {
					t.Fatal("wrong answer matched")
				}
			}
			stop() // DPR/DPA
			select {
			case <-ended:
			case <-time.After(3 * time.Second):
				t.Fatal("server connection did not end")
			}
		})
	}
}

// RFC 6733 §11.5 — PPID 46.
func TestSCTPPayloadProtocolIdentifier(t *testing.T) {
	l := listen(t, TransportSCTP)
	go func() {
		if c, err := Dial(TransportSCTP, l.Addr().String(), time.Second); err == nil {
			defer c.Close()
			_, _ = c.Write([]byte("test"))
			time.Sleep(300 * time.Millisecond)
		}
	}()
	c, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	raw := c.(sctpConn).SCTPConn
	if err := raw.SubscribeEvents(sctp.SCTP_EVENT_DATA_IO); err != nil {
		t.Fatal(err)
	}
	// The first message may already be queued without metadata; the kernel
	// fills it in when it is read.
	_, info, err := raw.SCTPRead(make([]byte, 64))
	if err != nil {
		t.Fatal(err)
	}
	if info == nil || info.PPID != 46 {
		t.Fatalf("PPID = %+v, want 46", info)
	}
}

// rawServer completes the capabilities exchange by hand.
func rawServer(t *testing.T, c net.Conn) {
	t.Helper()
	cer, err := codec.DecodeMessage(c, 4096)
	if err != nil {
		t.Fatal(err)
	}
	if cer.Header.CommandCode != codec.CmdCapabilitiesExchange {
		t.Fatalf("first message is command %d, want CER", cer.Header.CommandCode)
	}
	srv := newPeer(t, testConfig("x:1", "server", "client"), nil)
	write(t, c, srv.capabilities(srv.answer(cer, codec.DiameterSuccess), c))
}

func write(t *testing.T, c net.Conn, m *codec.Message) {
	t.Helper()
	b, err := m.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write(b); err != nil {
		t.Fatal(err)
	}
}

func TestNothingOldIsSentAfterReconnect(t *testing.T) {
	l := listen(t, TransportTCP)
	p := newPeer(t, testConfig(l.Addr().String(), "client", "server"), nil)
	start(t, p)
	c, _ := l.Accept()
	rawServer(t, c)
	waitState(t, p, StateOpen)
	res := make(chan error, 1)
	go func() { _, err := p.Request(context.Background(), aar()); res <- err }()
	if _, err := codec.DecodeMessage(c, 4096); err != nil {
		t.Fatal(err)
	}
	// Queue messages on the dying session.
	p.mu.Lock()
	old := p.sess
	p.mu.Unlock()
	c.Close()
	if err := <-res; !errors.Is(err, ErrClosed) {
		t.Fatalf("waiting request got %v, want ErrClosed", err)
	}
	for i := 0; i < 4; i++ {
		_ = old.send(aar())
	}
	c2, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	rawServer(t, c2) // fails unless CER comes first
	_ = c2.SetReadDeadline(time.Now().Add(time.Second))
	// RFC 3539 Appendix A — a reopened connection starts with a watchdog.
	if m, err := codec.DecodeMessage(c2, 4096); err != nil || m.Header.CommandCode != codec.CmdDeviceWatchdog {
		t.Fatalf("expected DWR after reconnect: %v", err)
	}
	_ = c2.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if m, err := codec.DecodeMessage(c2, 4096); err == nil {
		t.Fatalf("old message sent on the new connection: command %d", m.Header.CommandCode)
	}
}

func TestReconnectDelayDoesNotGrow(t *testing.T) {
	l := listen(t, TransportTCP)
	p := newPeer(t, testConfig(l.Addr().String(), "client", "server"), nil)
	start(t, p)
	began := time.Now()
	for i := 0; i < 10; i++ { // doubling from 20 ms would take over 10 s
		c, err := l.Accept()
		if err != nil {
			t.Fatal(err)
		}
		rawServer(t, c)
		if i == 0 {
			waitState(t, p, StateOpen)
		} else {
			waitState(t, p, StateReopen)
		}
		c.Close()
		waitState(t, p, StateClosed)
	}
	if d := time.Since(began); d > 3*time.Second {
		t.Fatalf("10 reconnects took %s", d)
	}
}

func TestSlowHandlerDoesNotBlockWatchdogOrAnswers(t *testing.T) {
	l := listen(t, TransportTCP)
	release := make(chan struct{})
	defer close(release)
	var calls atomic.Int32
	cfg := testConfig(l.Addr().String(), "client", "server")
	cfg.QueueLength = 2
	p := newPeer(t, cfg, func(*codec.Message) *codec.Message { calls.Add(1); <-release; return nil })
	start(t, p)
	c, _ := l.Accept()
	defer c.Close()
	rawServer(t, c)
	waitState(t, p, StateOpen)
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))

	write(t, c, aar())
	for calls.Load() == 0 {
		time.Sleep(time.Millisecond)
	}
	write(t, c, aar())
	write(t, c, aar())
	over := aar()
	write(t, c, over) // queue of 2 is full
	m, err := codec.DecodeMessage(c, 4096)
	if err != nil {
		t.Fatal(err)
	}
	rc, _ := m.FindAVP(codec.CodeResultCode, 0).Uint32()
	if m.Header.HopByHop != over.Header.HopByHop || rc != codec.DiameterTooBusy || m.Header.Flags&codec.FlagError == 0 {
		t.Fatalf("overflow answer: code %d flags %x", rc, m.Header.Flags)
	}
	write(t, c, codec.NewRequest(codec.CmdDeviceWatchdog, 0).NonProxiable().Build())
	if m, err = codec.DecodeMessage(c, 4096); err != nil || m.Header.CommandCode != codec.CmdDeviceWatchdog {
		t.Fatalf("no DWA while the handler is busy: %v", err)
	}
}

// RFC 3539 §3.4.1 — DWR, then SUSPECT, then close.
func TestWatchdogClosesSilentPeer(t *testing.T) {
	l := listen(t, TransportTCP)
	p := newPeer(t, testConfig(l.Addr().String(), "client", "server"), nil)
	p.cfg.WatchdogInterval = watchdogJitter + 50*time.Millisecond // below the config minimum, for speed
	start(t, p)
	c, _ := l.Accept()
	defer c.Close()
	rawServer(t, c)
	_ = c.SetReadDeadline(time.Now().Add(20 * time.Second))
	m, err := codec.DecodeMessage(c, 4096)
	if err != nil || m.Header.CommandCode != codec.CmdDeviceWatchdog {
		t.Fatalf("expected DWR: %v", err)
	}
	if _, err = codec.DecodeMessage(c, 4096); err == nil {
		t.Fatal("second message sent; a watchdog must not be repeated")
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		t.Fatal("silent peer was not closed")
	}
}

func TestInboundRejections(t *testing.T) {
	for name, tc := range map[string]struct {
		fqdn string
		app  uint32
		want uint32
	}{
		"unknown peer": {"stranger", testApp, codec.DiameterUnknownPeer},
		"no common":    {"client", 1234, codec.DiameterNoCommonApp},
		"relay":        {"client", codec.AppRelayAgent, codec.DiameterSuccess},
	} {
		t.Run(name, func(t *testing.T) {
			l := listen(t, TransportTCP)
			srv := newPeer(t, testConfig("x:1", "server", "client"), nil)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			go func() {
				if c, err := l.Accept(); err == nil {
					_ = srv.RunInbound(ctx, c)
				}
			}()
			c, err := net.Dial("tcp", l.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			cfg := testConfig("x:1", tc.fqdn, "server")
			cfg.AppIDs = []uint32{tc.app}
			cli := newPeer(t, cfg, nil)
			write(t, c, cli.capabilities(codec.NewRequest(codec.CmdCapabilitiesExchange, 0), c))
			_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
			m, err := codec.DecodeMessage(c, 4096)
			if err != nil {
				t.Fatal(err)
			}
			if rc, _ := m.FindAVP(codec.CodeResultCode, 0).Uint32(); rc != tc.want {
				t.Fatalf("Result-Code %d, want %d", rc, tc.want)
			}
		})
	}
}

func TestAnswerCopiesSessionIDAndProxyInfo(t *testing.T) {
	p := newPeer(t, testConfig("x:1", "client", "server"), nil)
	req := aar()
	req.AVPs = append(req.AVPs, codec.NewString(codec.CodeSessionID, 0, 0x40, "s;1;1"),
		codec.NewString(codec.CodeProxyInfo, 0, 0x40, "one"), codec.NewString(codec.CodeProxyInfo, 0, 0x40, "two"))
	ans := p.answer(req, codec.DiameterSuccess).Build()
	pi := ans.FindAVPs(codec.CodeProxyInfo, 0)
	if ans.AVPs[0].Code != codec.CodeSessionID || len(pi) != 2 || string(pi[0].Data) != "one" {
		t.Fatalf("answer AVPs: %+v", ans.AVPs)
	}
}

func TestConfigRequiresEverything(t *testing.T) {
	if (Config{}).Validate() == nil {
		t.Fatal("empty configuration accepted")
	}
	c := testConfig("x:1", "a", "b")
	c.WatchdogInterval = 5 * time.Second
	if c.Validate() == nil {
		t.Fatal("watchdog below the RFC 3539 minimum accepted")
	}
}
