package diameter

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"testing"
	"time"

	"vectorcore-ims/internal/diameter/codec"
)

// dra is a hand-driven server with one open connection.
type dra struct {
	l net.Listener
	c net.Conn
}

func (d *dra) accept(t *testing.T) {
	t.Helper()
	c, err := d.l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	d.c = c
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	rawServer(t, c)
}

func (d *dra) read(t *testing.T) *codec.Message {
	t.Helper()
	m, err := codec.DecodeMessage(d.c, 4096)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// request reads up to the next application request, ignoring watchdogs.
func (d *dra) request(t *testing.T) *codec.Message {
	t.Helper()
	for {
		if m := d.read(t); m.Header.CommandCode != codec.CmdDeviceWatchdog {
			return m
		}
	}
}

func (d *dra) answer(t *testing.T, m *codec.Message) {
	t.Helper()
	write(t, d.c, codec.NewAnswer(m).Add(codec.NewUint32(codec.CodeResultCode, 0, 0x40, codec.DiameterSuccess)).Build())
}

func poolOf(t *testing.T, n int, watchdog time.Duration) (*Pool, []*dra) {
	t.Helper()
	var peers []*Peer
	var dras []*dra
	for i := range n {
		d := &dra{l: listen(t, TransportTCP)}
		cfg := testConfig(d.l.Addr().String(), "client", "server")
		cfg.Name = string(rune('a' + i))
		p := newPeer(t, cfg, nil)
		p.cfg.WatchdogInterval = watchdog
		start(t, p)
		d.accept(t)
		waitState(t, p, StateOpen)
		peers, dras = append(peers, p), append(dras, d)
	}
	// All test servers answer as "server", so NewPool's uniqueness check is skipped.
	return &Pool{peers: peers, policy: Backup, log: slog.New(slog.DiscardHandler)}, dras
}

type result struct {
	m   *codec.Message
	err error
}

func send(p *Pool, m *codec.Message) chan result {
	ch := make(chan result, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		a, err := p.Request(ctx, m)
		ch <- result{a, err}
	}()
	return ch
}

func ok(t *testing.T, ch chan result) {
	t.Helper()
	if r := <-ch; r.err != nil {
		t.Fatal(r.err)
	}
}

func TestPoolPrefersFirst(t *testing.T) {
	p, d := poolOf(t, 2, 30*time.Second)
	ch := send(p, aar())
	d[0].answer(t, d[0].request(t))
	ok(t, ch)
}

func TestPoolRoundRobin(t *testing.T) {
	p, d := poolOf(t, 2, 30*time.Second)
	p.policy = RoundRobin
	for i := range 4 {
		ch := send(p, aar())
		d[i%2].answer(t, d[i%2].request(t))
		ok(t, ch)
	}
	d[0].c.Close()
	waitState(t, p.peers[0], StateClosed)
	for range 2 { // the failed peer is skipped
		ch := send(p, aar())
		d[1].answer(t, d[1].request(t))
		ok(t, ch)
	}
}

// RFC 6733 §5.5.4 — T flag, same End-to-End, new Hop-by-Hop.
func TestPoolFailsOverOnClose(t *testing.T) {
	p, d := poolOf(t, 2, 30*time.Second)
	ch := send(p, aar())
	first := d[0].request(t)
	d[0].c.Close()
	second := d[1].request(t)
	if first.Header.Flags&codec.FlagRetransmit != 0 || second.Header.Flags&codec.FlagRetransmit == 0 ||
		first.Header.EndToEnd != second.Header.EndToEnd || first.Header.HopByHop == second.Header.HopByHop {
		t.Fatalf("first %+v second %+v", first.Header, second.Header)
	}
	d[1].answer(t, second)
	ok(t, ch)
}

// RFC 3539 §3.4.1 [3] — a silent peer loses its requests before it is closed.
func TestPoolFailsOverOnSuspect(t *testing.T) {
	p, d := poolOf(t, 2, 30*time.Second)
	p.peers[0].mu.Lock()
	s := p.peers[0].sess
	p.peers[0].mu.Unlock()
	ch := send(p, aar())
	d[0].request(t)
	p.peers[0].swapState(s, StateOpen, StateSuspect)
	s.signalSuspect()
	d[1].answer(t, d[1].request(t))
	ok(t, ch)
	// Any message brings it back (Appendix A, OnReceive in SUSPECT).
	write(t, d[0].c, codec.NewRequest(codec.CmdDeviceWatchdog, 0).NonProxiable().Build())
	waitState(t, p.peers[0], StateOpen)
}

func TestPoolKeepsWaitingOnSuspectWithNoAlternate(t *testing.T) {
	p, d := poolOf(t, 1, 30*time.Second)
	p.peers[0].mu.Lock()
	s := p.peers[0].sess
	p.peers[0].mu.Unlock()
	ch := send(p, aar())
	m := d[0].request(t)
	s.signalSuspect()
	time.Sleep(20 * time.Millisecond)
	d[0].answer(t, m)
	ok(t, ch)
}

func TestPoolDoesNotMoveFixedDestination(t *testing.T) {
	p, d := poolOf(t, 2, 30*time.Second)
	req := aar()
	req.AVPs = append(req.AVPs, codec.NewString(codec.CodeDestinationHost, 0, 0x40, "SERVER"))
	ch := send(p, req)
	d[0].request(t)
	d[0].c.Close()
	if r := <-ch; !errors.Is(r.err, ErrClosed) {
		t.Fatalf("got %v, want ErrClosed", r.err)
	}
}

// RFC 3539 §3.4.1 [5] — a REOPEN peer carries no requests, even as the only one left.
func TestPoolNeverUsesReopen(t *testing.T) {
	p, d := poolOf(t, 2, 30*time.Second)
	d[0].c.Close()
	d[0].accept(t)
	waitState(t, p.peers[0], StateReopen)
	ch := send(p, aar())
	d[1].answer(t, d[1].request(t)) // the OPEN backup is used
	ok(t, ch)
	d[1].c.Close()
	waitState(t, p.peers[1], StateClosed)
	if _, err := p.Request(context.Background(), aar()); !errors.Is(err, ErrNotOpen) {
		t.Fatalf("got %v, want ErrNotOpen", err)
	}
}

// RFC 3539 §3.4.1 [5] — three answered watchdogs return a peer to service.
func TestReopenNeedsThreeWatchdogs(t *testing.T) {
	p, d := poolOf(t, 1, watchdogJitter+50*time.Millisecond)
	d[0].c.Close()
	d[0].accept(t)
	for i := 0; i < 3; i++ {
		waitState(t, p.peers[0], StateReopen)
		m := d[0].read(t)
		if m.Header.CommandCode != codec.CmdDeviceWatchdog {
			t.Fatalf("command %d, want watchdog", m.Header.CommandCode)
		}
		d[0].answer(t, m)
	}
	waitState(t, p.peers[0], StateOpen)
}

func TestPoolRejectsDuplicates(t *testing.T) {
	a := newPeer(t, testConfig("x:1", "a", "same"), nil)
	b := newPeer(t, testConfig("x:1", "b", "SAME"), nil)
	if _, err := NewPool(slog.New(slog.DiscardHandler), Backup, a, b); err == nil {
		t.Fatal("duplicate FQDN accepted")
	}
	if _, err := NewPool(slog.New(slog.DiscardHandler), Backup); err == nil {
		t.Fatal("empty pool accepted")
	}
}
