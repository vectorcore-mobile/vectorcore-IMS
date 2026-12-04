package txn

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"vectorcore-ims/internal/sip"
	"vectorcore-ims/internal/transport"
)

// TS 24.229 V17.19.0 table 7.7.1, between IM CN subsystem elements.
var coreTimers = Timers{T1: 500 * time.Millisecond, T2: 4 * time.Second, T4: 5 * time.Second, D: 33 * time.Second}

// Same table, at the P-CSCF toward a UE.
var ueTimers = Timers{T1: 2 * time.Second, T2: 16 * time.Second, T4: 17 * time.Second, D: 129 * time.Second}

var us, peer = netip.MustParseAddrPort("192.0.2.1:5060"), netip.MustParseAddrPort("192.0.2.2:5070")

type sent struct {
	at   time.Duration
	dest transport.Dest
	m    *sip.Message
}

type rig struct {
	t     *testing.T
	l     *Layer
	start time.Time
	mu    sync.Mutex
	out   []sent
	fail  func(transport.Dest) error
	reqs  []*Server
	acks  int
	resps []int
	errs  []error
}

func newRig(t *testing.T, tm Timers) *rig {
	r := &rig{t: t, start: time.Now()}
	l, err := New(Config{SentBy: us, MaxTransactions: 10, ServerTimers: func(transport.Source) Timers { return tm }}, r, r, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	r.l = l
	return r
}

func (r *rig) Send(d transport.Dest, b []byte, fail func(error)) {
	m, err := sip.ParseDatagram(b)
	if err != nil {
		r.t.Errorf("sent bad message: %v", err)
	}
	r.mu.Lock()
	r.out = append(r.out, sent{time.Since(r.start), d, m})
	r.mu.Unlock()
	if r.fail != nil {
		if err := r.fail(d); err != nil {
			go fail(err)
		}
	}
}
func (r *rig) Request(tx *Server)                 { r.mu.Lock(); r.reqs = append(r.reqs, tx); r.mu.Unlock() }
func (r *rig) ACK(transport.Source, *sip.Message) { r.mu.Lock(); r.acks++; r.mu.Unlock() }
func (r *rig) cb() Callbacks {
	return Callbacks{
		Response: func(m *sip.Message) { r.mu.Lock(); r.resps = append(r.resps, m.StatusCode); r.mu.Unlock() },
		Failed:   func(err error) { r.mu.Lock(); r.errs = append(r.errs, err); r.mu.Unlock() },
	}
}

func (r *rig) in(network, s string) {
	m, err := sip.ParseDatagram([]byte(s))
	if err != nil {
		r.t.Fatal(err)
	}
	r.l.HandleSIP(transport.Source{Network: network, Remote: peer, Local: us}, m)
	synctest.Wait()
}

func text(method, extra string) string {
	return fmt.Sprintf("%s sip:b@x SIP/2.0\r\nVia: SIP/2.0/UDP 192.0.2.2:5070;branch=z9hG4bKabc\r\nFrom: <sip:a@x>;tag=1\r\nTo: <sip:b@x>\r\nCall-ID: c\r\nCSeq: 1 %s\r\n%s\r\n", method, method, extra)
}

func (r *rig) client(method, network string, tm Timers) *Client {
	m, _ := sip.ParseDatagram([]byte(text(method, "Route: <sip:r1;lr>\r\n")))
	v := r.l.Via(transport.Dest{Network: network}, sip.NewBranch())
	m.SetTopVia(&v)
	c, err := r.l.Send(m, transport.Dest{Network: network, Addr: peer}, tm, r.cb())
	if err != nil {
		r.t.Fatal(err)
	}
	return c
}

func (r *rig) answer(c *Client, code int) {
	m := sip.NewResponse(c.Request(), code, "totag")
	r.l.HandleSIP(transport.Source{Network: "udp", Remote: peer, Local: us}, m)
	synctest.Wait()
}

func (r *rig) times(what string) (out []time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, s := range r.out {
		if s.m.Method == what || fmt.Sprint(s.m.StatusCode) == what {
			out = append(out, s.at)
		}
	}
	return
}

func (r *rig) wantTimes(what string, secs ...float64) {
	r.t.Helper()
	got := r.times(what)
	var want []time.Duration
	for _, s := range secs {
		want = append(want, time.Duration(s*float64(time.Second)))
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		r.t.Errorf("%s sent at %v, want %v", what, got, want)
	}
}

func (r *rig) wantCount(clients, servers int) {
	r.t.Helper()
	if c, s := r.l.Count(); c != clients || s != servers {
		r.t.Errorf("%d clients, %d servers; want %d, %d", c, s, clients, servers)
	}
}

func run(t *testing.T, tm Timers, f func(r *rig)) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) { f(newRig(t, tm)) })
}

func TestInviteClientTimeout(t *testing.T) {
	for _, tc := range []struct {
		tm   Timers
		mult float64
	}{{coreTimers, 1}, {ueTimers, 4}} {
		run(t, tc.tm, func(r *rig) {
			r.client("INVITE", "udp", tc.tm)
			time.Sleep(64*tc.tm.T1 + time.Millisecond)
			m := tc.mult
			r.wantTimes("INVITE", 0, .5*m, 1.5*m, 3.5*m, 7.5*m, 15.5*m, 31.5*m)
			if len(r.errs) != 1 || !errors.Is(r.errs[0], ErrTimeout) {
				t.Error(r.errs)
			}
			r.wantCount(0, 0)
		})
	}
}

func TestNonInviteClientTimers(t *testing.T) {
	run(t, coreTimers, func(r *rig) {
		c := r.client("MESSAGE", "udp", coreTimers)
		time.Sleep(8 * time.Second)
		r.answer(c, 100) // then every T2
		time.Sleep(25 * time.Second)
		r.wantTimes("MESSAGE", 0, .5, 1.5, 3.5, 7.5, 11.5, 15.5, 19.5, 23.5, 27.5, 31.5)
		if len(r.errs) != 1 {
			t.Error(r.errs)
		}
	})
}

func TestNoRetransmissionOnTCP(t *testing.T) {
	run(t, coreTimers, func(r *rig) {
		c := r.client("MESSAGE", "tcp", coreTimers)
		time.Sleep(10 * time.Second)
		r.wantTimes("MESSAGE", 0)
		r.answer(c, 200)
		r.wantCount(0, 0) // timer K is 0
	})
}

func TestInviteClientReject(t *testing.T) {
	run(t, coreTimers, func(r *rig) {
		c := r.client("INVITE", "udp", coreTimers)
		r.answer(c, 180)
		time.Sleep(2 * time.Minute) // no timer B in Proceeding
		r.answer(c, 486)
		r.answer(c, 486)
		r.wantTimes("ACK", 120, 120)
		if fmt.Sprint(r.resps) != "[180 486]" || len(r.errs) != 0 {
			t.Error(r.resps, r.errs)
		}
		ack := r.out[len(r.out)-1].m
		via, _ := ack.TopVia()
		orig, _ := c.Request().TopVia()
		if via.String() != orig.String() || ack.Get("To") != "<sip:b@x>;tag=totag" || ack.Get("CSeq") != "1 ACK" || ack.Get("Route") != "<sip:r1;lr>" {
			t.Errorf("%s", ack.Bytes())
		}
		time.Sleep(32 * time.Second)
		r.wantCount(1, 0)
		time.Sleep(2 * time.Second)
		r.wantCount(0, 0)
	})
}

// RFC 6026 — every 2xx reaches the core, none is acknowledged here.
func TestInviteClientAccepted(t *testing.T) {
	run(t, coreTimers, func(r *rig) {
		c := r.client("INVITE", "tcp", coreTimers)
		r.answer(c, 200)
		r.answer(c, 200)
		r.answer(c, 486)
		if fmt.Sprint(r.resps) != "[200 200]" || len(r.times("ACK")) != 0 {
			t.Error(r.resps)
		}
		time.Sleep(33 * time.Second)
		r.answer(c, 200)
		if len(r.resps) != 2 || r.l.Dropped.Load() != 1 {
			t.Error("late 2xx was not dropped")
		}
	})
}

func TestLargeRequestUsesTCPThenUDP(t *testing.T) {
	run(t, coreTimers, func(r *rig) {
		r.fail = func(d transport.Dest) error {
			if d.Network == "tcp" {
				return syscall.ECONNREFUSED
			}
			return nil
		}
		m, _ := sip.ParseDatagram([]byte(text("MESSAGE", "X: "+strings.Repeat("x", 1300)+"\r\n")))
		v := r.l.Via(transport.Dest{Network: "udp"}, sip.NewBranch())
		m.SetTopVia(&v)
		if _, err := r.l.Send(m, transport.Dest{Network: "udp", Addr: peer}, coreTimers, r.cb()); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if len(r.out) != 2 || r.out[0].dest.Network != "tcp" || r.out[1].dest.Network != "udp" || len(r.errs) != 0 {
			t.Fatalf("%+v %v", r.out, r.errs)
		}
		for i, want := range []string{"TCP", "UDP"} {
			if v, _ := r.out[i].m.TopVia(); v.Transport != want {
				t.Errorf("Via %s, want %s", v.Transport, want)
			}
		}
	})
}

func TestTransportErrorReported(t *testing.T) {
	run(t, coreTimers, func(r *rig) {
		r.fail = func(transport.Dest) error { return errors.New("down") }
		r.client("INVITE", "tcp", coreTimers)
		synctest.Wait()
		if len(r.errs) != 1 {
			t.Error(r.errs)
		}
		r.wantCount(0, 0)
	})
}

func TestInviteServerReject(t *testing.T) {
	run(t, coreTimers, func(r *rig) {
		r.in("udp", text("INVITE", ""))
		r.in("udp", text("INVITE", "")) // repeated: 100 again, core sees one
		r.wantTimes("100", 0, 0)
		if len(r.reqs) != 1 {
			t.Fatal(len(r.reqs))
		}
		timedOut := false
		r.reqs[0].OnAckTimeout = func() { timedOut = true }
		r.reqs[0].Reply(486)
		time.Sleep(33 * time.Second)
		r.wantTimes("486", 0, .5, 1.5, 3.5, 7.5, 11.5, 15.5, 19.5, 23.5, 27.5, 31.5)
		synctest.Wait()
		if !timedOut {
			t.Error("missing ACK not reported")
		}
		r.wantCount(0, 0)
	})
}

func TestInviteServerAck(t *testing.T) {
	run(t, coreTimers, func(r *rig) {
		r.in("udp", text("INVITE", ""))
		r.reqs[0].Reply(486)
		r.in("udp", text("ACK", ""))
		r.in("udp", text("ACK", ""))
		time.Sleep(4 * time.Second)
		r.wantTimes("486", 0)
		r.wantCount(0, 1)
		time.Sleep(2 * time.Second)
		r.wantCount(0, 0)
		if r.acks != 0 {
			t.Error("ACK for a non-2xx reached the core")
		}
	})
}

func TestInviteServerAccepted(t *testing.T) {
	run(t, coreTimers, func(r *rig) {
		r.in("udp", text("INVITE", ""))
		r.reqs[0].Reply(200)
		r.in("udp", text("INVITE", ""))
		r.in("udp", text("ACK", ""))
		r.wantTimes("200", 0)
		if r.acks != 1 || len(r.reqs) != 1 || r.reqs[0].Respond(sip.NewResponse(r.reqs[0].Req, 486, "x")) {
			t.Error("bad Accepted behaviour")
		}
		time.Sleep(33 * time.Second)
		r.wantCount(0, 0)
	})
}

// RFC 4320
func TestNonInviteServer(t *testing.T) {
	run(t, coreTimers, func(r *rig) {
		r.in("udp", text("MESSAGE", ""))
		r.in("udp", text("MESSAGE", ""))
		time.Sleep(4 * time.Second)
		r.wantTimes("100", 3.5)
		tx := r.reqs[0]
		if tx.Respond(sip.NewResponse(tx.Req, 180, "x")) || tx.Respond(sip.NewResponse(tx.Req, 408, "x")) {
			t.Error("180 or 408 was sent for a non-INVITE")
		}
		tx.Reply(200)
		r.in("udp", text("MESSAGE", ""))
		r.wantTimes("200", 4, 4)
		time.Sleep(33 * time.Second)
		r.wantCount(0, 0)
	})
}

func TestResponseAddress(t *testing.T) {
	for via, want := range map[string]string{
		"SIP/2.0/UDP 192.0.2.2:5099;branch=z9hG4bKa":                         "192.0.2.2:5099",
		"SIP/2.0/UDP 192.0.2.2;branch=z9hG4bKa":                              "192.0.2.2:5060",
		"SIP/2.0/UDP 10.0.0.1:5099;rport;branch=z9hG4bKa":                    "192.0.2.2:5070",
		"SIP/2.0/UDP host.example:5099;branch=z9hG4bKa":                      "192.0.2.2:5099",
		"SIP/2.0/UDP 192.0.2.2;branch=z9hG4bKa;received=203.0.113.9;rport=1": "192.0.2.2:5060",
	} {
		run(t, coreTimers, func(r *rig) {
			r.in("udp", strings.Replace(text("INVITE", ""), "SIP/2.0/UDP 192.0.2.2:5070;branch=z9hG4bKabc", via, 1))
			if got := r.out[0].dest.Addr.String(); got != want {
				t.Errorf("%s: response to %s, want %s", via, got, want)
			}
			if strings.Contains(string(r.out[0].m.Bytes()), "203.0.113.9") {
				t.Error("forged received kept")
			}
		})
	}
}

func TestLimitsAndStrays(t *testing.T) {
	run(t, coreTimers, func(r *rig) {
		for i := range 12 {
			r.in("udp", strings.Replace(text("MESSAGE", ""), "bKabc", fmt.Sprintf("bK%d", i), 1))
		}
		if n := len(r.times("503")); n != 2 {
			t.Errorf("%d refused, want 2", n)
		}
		r.in("udp", "SIP/2.0 200 OK\r\nVia: SIP/2.0/UDP 203.0.113.1;branch=z9hG4bKq\r\nCSeq: 1 INVITE\r\n\r\n")
		if r.l.Dropped.Load() != 3 {
			t.Error(r.l.Dropped.Load())
		}
		m, err := sip.ParseDatagram([]byte(strings.Replace(text("MESSAGE", ""), "\r\n\r\n", "\r\nl: 9\r\n\r\nabc", 1)))
		if !errors.Is(err, sip.ErrTruncated) {
			t.Fatal(err)
		}
		r.l.HandleTruncated(transport.Source{Network: "udp", Remote: peer}, m)
		if len(r.times("400")) != 1 {
			t.Error("cut-off request was not answered with 400")
		}
		time.Sleep(time.Minute)
		for _, tx := range r.reqs {
			tx.Terminate()
		}
		r.wantCount(0, 0)
	})
}

// A CANCEL shares the branch but is its own transaction.
func TestFindInvite(t *testing.T) {
	run(t, coreTimers, func(r *rig) {
		r.in("udp", text("INVITE", ""))
		r.in("udp", text("CANCEL", ""))
		if len(r.reqs) != 2 || r.l.FindInvite(r.reqs[1].Req) != r.reqs[0] {
			t.Error("INVITE not found")
		}
		for _, tx := range r.reqs {
			tx.Terminate()
		}
	})
}

// A peer that cannot be dialled (behind a NAT) gets large requests over UDP.
func TestLargeRequestStaysOnUDPWithNoDial(t *testing.T) {
	run(t, coreTimers, func(r *rig) {
		m, _ := sip.ParseDatagram([]byte(text("MESSAGE", "X: "+strings.Repeat("x", 1300)+"\r\n")))
		v := r.l.Via(transport.Dest{Network: "udp"}, sip.NewBranch())
		m.SetTopVia(&v)
		if _, err := r.l.Send(m, transport.Dest{Network: "udp", Addr: peer, NoDial: true}, coreTimers, r.cb()); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if len(r.out) == 0 || r.out[0].dest.Network != "udp" {
			t.Fatalf("%+v", r.out)
		}
	})
}
