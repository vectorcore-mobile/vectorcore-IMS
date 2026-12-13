package proxy

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"vectorcore-ims/internal/sip"
	"vectorcore-ims/internal/transport"
	"vectorcore-ims/internal/txn"
)

// TS 24.229 V17.19.0 table 7.7.1, between IM CN subsystem elements.
var timers = txn.Timers{T1: 500 * time.Millisecond, T2: 4 * time.Second, T4: 5 * time.Second, D: 33 * time.Second}

const timerC = 181 * time.Second

var (
	us   = netip.MustParseAddrPort("192.0.2.1:5060")
	ue   = netip.MustParseAddrPort("192.0.2.2:5060")
	hopA = netip.MustParseAddrPort("192.0.2.3:5060")
	hopB = netip.MustParseAddrPort("192.0.2.4:5060")
)

type out struct {
	dest transport.Dest
	m    *sip.Message
}

type rig struct {
	t     *testing.T
	l     *txn.Layer
	p     *Proxy
	d     Decision
	own   string
	delay time.Duration // in Route
	mu    sync.Mutex
	sent  []out
	fail  func(transport.Dest) error
	done  int
}

func (r *rig) Local(u sip.URI) bool { return u.Host == "192.0.2.1" || u.Host == "pcscf.example" }
func (r *rig) Route(req *Request) Decision {
	time.Sleep(r.delay)
	r.own = req.OwnRoute
	d := r.d
	d.OnDone = func() { r.mu.Lock(); r.done++; r.mu.Unlock() }
	return d
}
func (r *rig) Send(d transport.Dest, b []byte, fail func(error)) {
	m, err := sip.ParseDatagram(b)
	if err != nil {
		r.t.Error(err)
	}
	r.mu.Lock()
	r.sent = append(r.sent, out{d, m})
	r.mu.Unlock()
	if r.fail != nil {
		if err := r.fail(d); err != nil {
			go fail(err)
		}
	}
}

func test(t *testing.T, f func(r *rig)) {
	t.Helper()
	testCfg(t, nil, f)
}

// testCfg is test with a changed Config.
func testCfg(t *testing.T, change func(*Config), f func(r *rig)) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		r := &rig{t: t}
		r.d.Hops = []Hop{{Dest: transport.Dest{Network: "udp", Addr: hopA}, Timers: timers}, {Dest: transport.Dest{Network: "udp", Addr: hopB}, Timers: timers}}
		log := slog.New(slog.DiscardHandler)
		cfg := Config{TimerC: timerC, Schemes: []string{"sip", "tel"}, Supported: []string{"sec-agree"}}
		if change != nil {
			change(&cfg)
		}
		p, err := New(cfg, r, log)
		if err != nil {
			t.Fatal(err)
		}
		l, err := txn.New(txn.Config{SentBy: us, MaxTransactions: 100, ServerTimers: func(transport.Source) txn.Timers { return timers }}, r, p, log)
		if err != nil {
			t.Fatal(err)
		}
		p.Attach(l, r)
		r.p, r.l = p, l
		f(r)
		// Whatever happened, nothing may be left behind.
		time.Sleep(10 * time.Minute)
		synctest.Wait()
		if c, s := l.Count(); c != 0 || s != 0 || p.Active() != 0 {
			t.Errorf("left behind: %d client, %d server, %d contexts", c, s, p.Active())
		}
	})
}

func (r *rig) in(from netip.AddrPort, m *sip.Message) {
	m, err := sip.ParseDatagram(m.Bytes())
	if err != nil {
		r.t.Fatal(err)
	}
	r.l.HandleSIP(transport.Source{Network: "udp", Remote: from, Local: us}, m)
	synctest.Wait()
}

func msg(method, extra string) *sip.Message {
	m, err := sip.ParseDatagram([]byte(fmt.Sprintf("%s sip:b@x SIP/2.0\r\nVia: SIP/2.0/UDP 192.0.2.2:5060;branch=z9hG4bKabc\r\nFrom: <sip:a@x>;tag=1\r\nTo: <sip:b@x>\r\nCall-ID: c\r\nCSeq: 1 %s\r\n%s\r\nbody", method, method, extra)))
	if err != nil {
		panic(err)
	}
	return m
}

// to returns what was sent to one address, as methods and status codes.
func (r *rig) to(a netip.AddrPort) (s string, last *sip.Message) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, o := range r.sent {
		if o.dest.Addr == a {
			if o.m.IsRequest() {
				s += o.m.Method + " "
			} else {
				s += fmt.Sprint(o.m.StatusCode, " ")
			}
			last = o.m
		}
	}
	return strings.TrimSpace(s), last
}

func (r *rig) want(a netip.AddrPort, want string) *sip.Message {
	r.t.Helper()
	got, last := r.to(a)
	if got != want {
		r.t.Errorf("sent to %s: %q, want %q", a, got, want)
	}
	return last
}

func (r *rig) find(a netip.AddrPort, method string) *sip.Message {
	r.t.Helper()
	// Locked: a retransmission timer may be sending at the same time.
	r.mu.Lock()
	for _, o := range r.sent {
		if o.dest.Addr == a && o.m.Method == method {
			r.mu.Unlock()
			return o.m
		}
	}
	r.mu.Unlock()
	r.t.Fatalf("no %s sent to %s", method, a)
	return nil
}

func (r *rig) answer(a netip.AddrPort, method string, code int) {
	r.in(a, sip.NewResponse(r.find(a, method), code, "far"))
}

func TestForward(t *testing.T) {
	test(t, func(r *rig) {
		r.d.RecordRoute = "<sip:192.0.2.1;lr>"
		r.in(ue, msg("INVITE", "Max-Forwards: 10\r\nRoute: <sip:mo@pcscf.example;lr>, <sip:s.example;lr>\r\nRecord-Route: <sip:old;lr>\r\nX-New: kept\r\n"))
		m := r.want(hopA, "INVITE")
		routes, _ := m.List("Route")
		rr, _ := m.List("Record-Route")
		vias, _ := m.List("Via")
		if fmt.Sprint(routes) != "[<sip:s.example;lr>]" || fmt.Sprint(rr) != "[<sip:192.0.2.1;lr> <sip:old;lr>]" ||
			len(vias) != 2 || m.Get("Max-Forwards") != "9" || m.Get("X-New") != "kept" || string(m.Body) != "body" || m.RequestURI != "sip:b@x" {
			t.Errorf("%s", m.Bytes())
		}
		if r.own != "sip:mo@pcscf.example;lr" {
			t.Errorf("own route %q", r.own)
		}
		r.answer(hopA, "INVITE", 100) // not passed on
		r.answer(hopA, "INVITE", 180)
		r.answer(hopA, "INVITE", 200)
		r.answer(hopA, "INVITE", 200) // repeated 2xx passes
		last := r.want(ue, "100 180 200 200")
		if v, _ := last.List("Via"); len(v) != 1 || last.Get("To") != "<sip:b@x>;tag=far" {
			t.Errorf("%s", last.Bytes())
		}
		ack := msg("ACK", "")
		v, _ := ack.TopVia()
		v.Params.Set("branch", "z9hG4bKack")
		ack.SetTopVia(&v)
		r.in(ue, ack)
		r.in(ue, ack)
		r.want(hopA, "INVITE ACK ACK")
		a, b := r.sent[len(r.sent)-1].m, r.sent[len(r.sent)-2].m
		if a.Get("Via") != b.Get("Via") || a.Get("Max-Forwards") != "70" {
			t.Error("repeated ACK differs")
		}
	})
}

func TestReject(t *testing.T) {
	for name, tc := range map[string]struct {
		m    *sip.Message
		code string
	}{
		"hops":     {msg("MESSAGE", "Max-Forwards: 0\r\n"), "483"},
		"forwards": {msg("MESSAGE", "Max-Forwards: x\r\n"), "400"},
		"require":  {msg("MESSAGE", "Proxy-Require: sec-agree, foo\r\n"), "420"},
		"route":    {msg("MESSAGE", "Route: <sip:x\r\n"), "400"},
		"two To":   {msg("MESSAGE", "To: <sip:z>\r\n"), "400"},
	} {
		t.Run(name, func(t *testing.T) {
			test(t, func(r *rig) {
				r.in(ue, tc.m)
				m := r.want(ue, tc.code)
				if tc.code == "420" && m.Get("Unsupported") != "foo" {
					t.Error(m.Get("Unsupported"))
				}
				r.want(hopA, "")
			})
		})
	}
	test(t, func(r *rig) {
		m := msg("MESSAGE", "")
		m.RequestURI = "http://x"
		r.in(ue, m)
		r.want(ue, "416")
	})
	test(t, func(r *rig) {
		r.d.Reject = 403
		r.in(ue, msg("MESSAGE", "Proxy-Require: sec-agree\r\n"))
		r.want(ue, "403")
		if r.done != 1 {
			t.Error("OnDone not called")
		}
	})
}

// Figure in RFC 3261 §16.4: the sender is a strict router.
func TestStrictRouting(t *testing.T) {
	test(t, func(r *rig) {
		m := msg("MESSAGE", "Route: <sip:strict.example>, <sip:real@x>\r\n")
		m.RequestURI = "sip:192.0.2.1;lr"
		r.in(ue, m)
		got := r.want(hopA, "MESSAGE")
		// The next hop has no lr either, so it is put in the Request-URI.
		if got.RequestURI != "sip:strict.example" || got.Get("Route") != "<sip:real@x>" {
			t.Errorf("%s", got.Bytes())
		}
		r.answer(hopA, "MESSAGE", 200)
	})
}

func TestFailover(t *testing.T) {
	test(t, func(r *rig) { // connection error
		r.fail = func(d transport.Dest) error {
			if d.Addr == hopA {
				return errors.New("down")
			}
			return nil
		}
		r.in(ue, msg("INVITE", ""))
		r.want(hopB, "INVITE")
		a, _ := r.find(hopA, "INVITE").TopVia()
		b, _ := r.find(hopB, "INVITE").TopVia()
		if a.Branch() == b.Branch() {
			t.Error("same branch used twice")
		}
		r.answer(hopB, "INVITE", 486)
		r.want(ue, "100 486")
		r.in(ue, msg("ACK", ""))
	})
	test(t, func(r *rig) { // 503 from both becomes 500
		r.in(ue, msg("MESSAGE", ""))
		r.answer(hopA, "MESSAGE", 503)
		r.answer(hopB, "MESSAGE", 503)
		r.want(ue, "500")
	})
	test(t, func(r *rig) { // silence
		r.in(ue, msg("INVITE", ""))
		time.Sleep(65 * time.Second)
		synctest.Wait()
		if s, _ := r.to(ue); !strings.HasPrefix(s, "100 408") {
			t.Error(s)
		}
	})
	test(t, func(r *rig) { // RFC 4320: no 408 for a non-INVITE
		r.in(ue, msg("MESSAGE", ""))
		time.Sleep(65 * time.Second)
		synctest.Wait()
		r.want(ue, "100")
		if r.done != 1 {
			t.Error("OnDone not called")
		}
	})
}

// A hop with its own Route list gets that list, and the next hop gets its own.
func TestHopRoute(t *testing.T) {
	test(t, func(r *rig) {
		r.d.Hops[0].Route = []string{"<sip:a.example;lr>"}
		r.d.Hops[1].Route = []string{"<sip:b.example;lr>"}
		r.in(ue, msg("MESSAGE", ""))
		if got := r.find(hopA, "MESSAGE").Get("Route"); got != "<sip:a.example;lr>" {
			t.Errorf("first Route %q", got)
		}
		r.answer(hopA, "MESSAGE", 503)
		if got := r.find(hopB, "MESSAGE").Get("Route"); got != "<sip:b.example;lr>" {
			t.Errorf("second Route %q", got)
		}
		r.answer(hopB, "MESSAGE", 200)
		r.want(ue, "200")
	})
}

// A hop with its own Request-URI gets it; a hop without keeps the request's.
func TestHopRequestURI(t *testing.T) {
	test(t, func(r *rig) {
		r.d.Hops[0].RequestURI = "sip:s1.example:6060"
		r.in(ue, msg("MESSAGE", ""))
		first := r.find(hopA, "MESSAGE")
		if first.RequestURI != "sip:s1.example:6060" {
			t.Errorf("first Request-URI %q", first.RequestURI)
		}
		r.answer(hopA, "MESSAGE", 503)
		if got := r.find(hopB, "MESSAGE").RequestURI; got == "sip:s1.example:6060" {
			t.Errorf("second Request-URI %q", got)
		}
		r.answer(hopB, "MESSAGE", 200)
		r.want(ue, "200")
	})
}

// Hop.Edit changes only the copy sent to its own hop.
func TestHopEdit(t *testing.T) {
	test(t, func(r *rig) {
		r.d.Hops[0].Edit = func(m *sip.Message) { m.Set("X-Hop", "a") }
		r.in(ue, msg("MESSAGE", ""))
		if got := r.find(hopA, "MESSAGE").Get("X-Hop"); got != "a" {
			t.Errorf("first hop %q", got)
		}
		r.answer(hopA, "MESSAGE", 503)
		if got := r.find(hopB, "MESSAGE").Get("X-Hop"); got != "" {
			t.Errorf("second hop %q", got)
		}
		r.answer(hopB, "MESSAGE", 200)
		r.want(ue, "200")
	})
}

func TestHopTimeout(t *testing.T) {
	test(t, func(r *rig) { // the first hop is given up, the second answers
		r.d.Hops[0].Timeout = 5 * time.Second
		r.in(ue, msg("MESSAGE", ""))
		r.want(hopA, "MESSAGE")
		time.Sleep(5*time.Second + time.Millisecond)
		synctest.Wait()
		r.find(hopB, "MESSAGE")
		r.answer(hopA, "MESSAGE", 200) // too late: dropped
		r.answer(hopB, "MESSAGE", 404)
		r.want(ue, "100 404") // a 100 to a slow non-INVITE (RFC 4320 §4.1)
	})
	test(t, func(r *rig) { // an answer in time stops the timer
		r.d.Hops[0].Timeout = 5 * time.Second
		r.in(ue, msg("MESSAGE", ""))
		r.answer(hopA, "MESSAGE", 200)
		time.Sleep(5*time.Second + time.Millisecond)
		synctest.Wait()
		r.want(hopB, "")
		r.want(ue, "200")
	})
	test(t, func(r *rig) { // INVITE: a 100 does not stop it; the hop gets a CANCEL (RFC 3261 §9.1)
		r.d.Hops[0].Timeout = 5 * time.Second
		r.in(ue, msg("INVITE", ""))
		r.answer(hopA, "INVITE", 100)
		time.Sleep(5*time.Second + time.Millisecond)
		synctest.Wait()
		r.find(hopB, "INVITE")
		if got, _ := r.to(hopA); !strings.HasSuffix(got, "CANCEL") {
			t.Errorf("sent to hopA: %q", got)
		}
		r.answer(hopA, "INVITE", 302) // late: not passed on
		r.answer(hopA, "INVITE", 487)
		r.answer(hopB, "INVITE", 486)
		r.want(ue, "100 486")
		r.in(ue, msg("ACK", ""))
	})
	test(t, func(r *rig) { // INVITE: silent hop, CANCEL on its late provisional; no hop left: 408
		r.d.Hops = r.d.Hops[:1]
		r.d.Hops[0].Timeout = 5 * time.Second
		r.in(ue, msg("INVITE", ""))
		time.Sleep(5*time.Second + time.Millisecond)
		synctest.Wait()
		r.want(ue, "100 408")
		r.answer(hopA, "INVITE", 180)
		if got, _ := r.to(hopA); strings.Count(got, "CANCEL") != 1 {
			t.Errorf("sent to hopA: %q", got)
		}
		r.answer(hopA, "INVITE", 487)
		r.in(ue, msg("ACK", ""))
	})
	test(t, func(r *rig) { // INVITE: a final response in time stops it
		r.d.Hops[0].Timeout = 5 * time.Second
		r.in(ue, msg("INVITE", ""))
		r.answer(hopA, "INVITE", 180)
		r.answer(hopA, "INVITE", 486)
		r.in(ue, msg("ACK", ""))
		time.Sleep(5*time.Second + time.Millisecond)
		synctest.Wait()
		r.want(hopB, "")
		r.want(ue, "100 180 486")
	})
}

func TestCancel(t *testing.T) {
	test(t, func(r *rig) {
		r.in(ue, msg("INVITE", ""))
		r.in(ue, msg("CANCEL", ""))
		r.want(hopA, "INVITE") // RFC 3261 §9.1: wait for a provisional
		r.answer(hopA, "INVITE", 180)
		c := r.want(hopA, "INVITE CANCEL")
		cv, _ := c.TopVia()
		iv, _ := r.find(hopA, "INVITE").TopVia()
		if cv.Branch() != iv.Branch() {
			t.Error("CANCEL has another branch")
		}
		r.answer(hopA, "CANCEL", 200)
		r.answer(hopA, "INVITE", 487)
		r.want(ue, "100 200 180 487")
		r.want(hopA, "INVITE CANCEL ACK")
		r.in(ue, msg("ACK", ""))
		if r.done != 1 {
			t.Error("OnDone not called once")
		}
	})
	test(t, func(r *rig) { // RFC 3326 §2: the caller's Reason is copied
		r.in(ue, msg("INVITE", ""))
		r.answer(hopA, "INVITE", 180)
		r.in(ue, msg("CANCEL", "Reason: SIP;cause=408;text=\"no reply\"\r\nReason: Q.850;cause=19\r\n"))
		c := r.find(hopA, "CANCEL")
		if got := reasons(c); len(got) != 2 || got[0] != `SIP;cause=408;text="no reply"` || got[1] != "Q.850;cause=19" {
			t.Errorf("Reason = %q", got)
		}
	})
	test(t, func(r *rig) { // during Route
		r.delay = time.Second
		r.in(ue, msg("INVITE", ""))
		r.in(ue, msg("CANCEL", ""))
		time.Sleep(1001 * time.Millisecond)
		r.want(hopA, "")
		if s, _ := r.to(ue); !strings.HasPrefix(s, "100 200 487") {
			t.Error(s)
		}
	})
	test(t, func(r *rig) { // the far end never answers the INVITE
		r.in(ue, msg("INVITE", ""))
		r.answer(hopA, "INVITE", 180)
		r.in(ue, msg("CANCEL", ""))
		r.answer(hopA, "CANCEL", 200)
		time.Sleep(32*time.Second + time.Millisecond)
		synctest.Wait()
		if s, _ := r.to(ue); !strings.HasPrefix(s, "100 180 200 487") {
			t.Error(s)
		}
	})
	test(t, func(r *rig) { // no INVITE: forwarded, not answered
		r.in(ue, msg("CANCEL", ""))
		r.want(hopA, "CANCEL")
		r.want(ue, "")
	})
	test(t, func(r *rig) { // the call was answered first
		r.in(ue, msg("INVITE", ""))
		r.answer(hopA, "INVITE", 200)
		r.in(ue, msg("CANCEL", ""))
		r.want(hopA, "INVITE")
		r.want(ue, "100 200 200")
	})
}

func TestTimerC(t *testing.T) {
	test(t, func(r *rig) {
		r.in(ue, msg("INVITE", ""))
		r.answer(hopA, "INVITE", 180)
		time.Sleep(100 * time.Second)
		r.answer(hopA, "INVITE", 183) // restarts it
		time.Sleep(100 * time.Second)
		r.want(hopA, "INVITE")
		time.Sleep(81*time.Second + time.Millisecond)
		synctest.Wait()
		if got, _ := r.to(hopA); !strings.HasSuffix(got, "INVITE CANCEL") || strings.Count(got, "CANCEL") != 1 {
			t.Errorf("sent to hopA: %q", got) // INVITE retransmitted over UDP, then one CANCEL
		}
		r.answer(hopA, "CANCEL", 200)
		r.answer(hopA, "INVITE", 487)
		r.want(ue, "100 180 183 487")
		r.in(ue, msg("ACK", ""))
	})
	if _, err := New(Config{TimerC: 3 * time.Minute, Schemes: []string{"sip"}}, &rig{}, nil); err == nil {
		t.Error("timer C of 3 minutes accepted")
	}
}

func TestHopWait(t *testing.T) {
	test(t, func(r *rig) { // an INVITE hop that stays silent is given up; a late provisional gets a CANCEL
		r.d.Hops[0].Wait = 2 * time.Second
		r.in(ue, msg("INVITE", ""))
		time.Sleep(2*time.Second + time.Millisecond)
		synctest.Wait()
		r.find(hopB, "INVITE")
		r.answer(hopA, "INVITE", 180)
		if got, _ := r.to(hopA); !strings.HasSuffix(got, "INVITE CANCEL") || strings.Count(got, "CANCEL") != 1 {
			t.Errorf("sent to hopA: %q", got) // INVITE retransmitted over UDP, then one CANCEL
		}
		r.answer(hopA, "INVITE", 487)
		r.answer(hopB, "INVITE", 486)
		r.want(ue, "100 486") // nothing from the given-up hop
		r.in(ue, msg("ACK", ""))
	})
	test(t, func(r *rig) { // a 2xx that crosses the CANCEL goes to Abandoned (RFC 3261 §9.1)
		r.d.Hops[0].Wait = 2 * time.Second
		var got []int
		r.d.Abandoned = func(m *sip.Message) { r.mu.Lock(); got = append(got, m.StatusCode); r.mu.Unlock() }
		r.in(ue, msg("INVITE", ""))
		time.Sleep(2*time.Second + time.Millisecond)
		synctest.Wait()
		r.find(hopB, "INVITE")
		r.answer(hopA, "INVITE", 180)
		r.answer(hopA, "INVITE", 183) // a second provisional: no second CANCEL
		if sent, _ := r.to(hopA); strings.Count(sent, "CANCEL") != 1 {
			t.Errorf("sent to hopA: %q", sent)
		}
		r.answer(hopA, "INVITE", 200)
		r.mu.Lock()
		if len(got) != 1 || got[0] != 200 {
			t.Errorf("Abandoned got %v", got)
		}
		r.mu.Unlock()
		r.answer(hopB, "INVITE", 486)
		r.want(ue, "100 486") // the given-up hop's 200 is not passed on
		r.in(ue, msg("ACK", ""))
	})
	test(t, func(r *rig) { // no Abandoned: the late 2xx is passed on, the hop tried since is cancelled (RFC 3261 §16.7)
		r.d.Hops[0].Wait = 2 * time.Second
		r.in(ue, msg("INVITE", ""))
		time.Sleep(2*time.Second + time.Millisecond)
		synctest.Wait()
		r.answer(hopB, "INVITE", 180)
		r.answer(hopA, "INVITE", 180) // the given-up hop: CANCEL
		r.answer(hopA, "INVITE", 200)
		r.want(ue, "100 180 200")
		if got, _ := r.to(hopB); !strings.HasSuffix(got, "CANCEL") || strings.Count(got, "CANCEL") != 1 {
			t.Errorf("sent to hopB: %q", got)
		}
		r.answer(hopB, "INVITE", 487)
		r.answer(hopA, "INVITE", 200) // a retransmitted 2xx passes too
		r.want(ue, "100 180 200 200")
	})
	test(t, func(r *rig) { // the hop tried since has sent nothing yet: CANCEL on its first provisional
		r.d.Hops[0].Wait = 2 * time.Second
		r.in(ue, msg("INVITE", ""))
		time.Sleep(2*time.Second + time.Millisecond)
		synctest.Wait()
		r.answer(hopA, "INVITE", 200)
		r.want(ue, "100 200")
		if got, _ := r.to(hopB); strings.Contains(got, "CANCEL") {
			t.Errorf("CANCEL before a provisional: %q", got)
		}
		r.answer(hopB, "INVITE", 180)
		if got, _ := r.to(hopB); strings.Count(got, "CANCEL") != 1 {
			t.Errorf("sent to hopB: %q", got)
		}
		r.answer(hopB, "INVITE", 487)
		r.want(ue, "100 200") // neither the 180 nor the 487 is passed on
	})
	test(t, func(r *rig) { // after a final response that was not a 2xx, the late 2xx still goes to the caller
		r.d.Hops[0].Wait = 2 * time.Second
		r.in(ue, msg("INVITE", ""))
		time.Sleep(2*time.Second + time.Millisecond)
		synctest.Wait()
		r.answer(hopB, "INVITE", 486)
		r.want(ue, "100 486")
		r.answer(hopA, "INVITE", 180)
		r.answer(hopA, "INVITE", 200)
		r.want(ue, "100 486 200")
		r.in(ue, msg("INVITE", "")) // a retransmitted INVITE still gets the 486
		r.want(ue, "100 486 200 486")
		r.in(ue, msg("ACK", ""))
	})
	test(t, func(r *rig) { // a 100 in time stops the wait
		r.d.Hops[0].Wait = 2 * time.Second
		r.in(ue, msg("INVITE", ""))
		r.answer(hopA, "INVITE", 100)
		time.Sleep(3 * time.Second)
		synctest.Wait()
		r.want(hopB, "")
		r.answer(hopA, "INVITE", 486)
		r.want(ue, "100 486")
		r.in(ue, msg("ACK", ""))
	})
}

func TestRecover(t *testing.T) {
	again := func(r *rig, gotLast *int, gotHeard *bool, ok bool) {
		r.d.Hops = r.d.Hops[:1]
		r.d.Recover = func(last *sip.Message, heard bool) (*sip.Message, Decision, bool) {
			*gotLast, *gotHeard = -1, heard
			if last != nil {
				*gotLast = last.StatusCode
			}
			m := msg("MESSAGE", "X-Again: yes\r\n")
			return m, Decision{Hops: []Hop{{Dest: transport.Dest{Network: "udp", Addr: hopB}, Timers: timers}},
				OnDone: func() { r.mu.Lock(); r.done++; r.mu.Unlock() }}, ok
		}
	}
	test(t, func(r *rig) { // a 500 without a provisional: the role goes on elsewhere
		var last int
		var heard bool
		again(r, &last, &heard, true)
		r.in(ue, msg("MESSAGE", ""))
		r.answer(hopA, "MESSAGE", 500)
		if last != 500 || heard {
			t.Errorf("Recover got %d, heard %v", last, heard)
		}
		if r.find(hopB, "MESSAGE").Get("X-Again") != "yes" {
			t.Error("the new request was not sent")
		}
		r.answer(hopB, "MESSAGE", 200)
		r.want(ue, "200")
	})
	test(t, func(r *rig) { // the role declines: the response is passed on
		var last int
		var heard bool
		again(r, &last, &heard, false)
		r.in(ue, msg("MESSAGE", ""))
		r.answer(hopA, "MESSAGE", 100)
		r.answer(hopA, "MESSAGE", 500)
		if !heard {
			t.Error("the 100 was not seen")
		}
		r.want(hopB, "")
		r.want(ue, "500")
	})
	test(t, func(r *rig) { // silence (Hop.Wait): last is nil
		var last int
		var heard bool
		again(r, &last, &heard, true)
		r.d.Hops[0].Wait = 2 * time.Second
		r.in(ue, msg("MESSAGE", ""))
		time.Sleep(2*time.Second + time.Millisecond)
		synctest.Wait()
		if last != -1 {
			t.Errorf("Recover got %d", last)
		}
		r.answer(hopB, "MESSAGE", 202)
		r.want(ue, "202")
	})
	test(t, func(r *rig) { // not once cancelled
		var last int
		var heard bool
		again(r, &last, &heard, true)
		r.in(ue, msg("INVITE", ""))
		r.answer(hopA, "INVITE", 180)
		c := msg("CANCEL", "")
		r.in(ue, c)
		r.answer(hopA, "INVITE", 487)
		r.want(hopB, "")
		r.in(ue, msg("ACK", ""))
	})
	test(t, func(r *rig) { // cancelled while Recover runs: 487, nothing sent on
		var last int
		var heard bool
		again(r, &last, &heard, true)
		release := make(chan struct{})
		rec := r.d.Recover
		r.d.Recover = func(m *sip.Message, h bool) (*sip.Message, Decision, bool) {
			<-release // a Diameter query, say
			return rec(m, h)
		}
		r.in(ue, msg("INVITE", ""))
		r.answer(hopA, "INVITE", 500) // returns although Recover blocks
		r.in(ue, msg("CANCEL", ""))
		close(release)
		synctest.Wait()
		if last != 500 {
			t.Errorf("Recover got %d", last)
		}
		r.want(hopB, "")
		if got, _ := r.to(ue); !strings.Contains(got, "487") {
			t.Errorf("sent to the caller: %q, want a 487", got)
		}
		r.in(ue, msg("ACK", ""))
	})
}
