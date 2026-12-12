package b2bua

import (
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

// Timers of TS 24.229 table 7.7.1 between IM CN subsystem elements.
var timers = txn.Timers{T1: 500 * time.Millisecond, T2: 4 * time.Second, T4: 5 * time.Second, D: 33 * time.Second}

var (
	inAddr  = netip.MustParseAddrPort("10.0.0.1:5060")
	outAddr = netip.MustParseAddrPort("10.0.0.2:5060")
)

// network joins the two sides of the engine and test user agents. All
// transports are TCP, so the transaction layer does not retransmit and only
// the engine's own retransmissions are seen.
type network struct {
	t      *testing.T
	mu     sync.Mutex
	layers map[netip.AddrPort]*txn.Layer
	uas    map[netip.Addr]*ua
}

type wire struct {
	n    *network
	from netip.AddrPort
}

func (w wire) Send(d transport.Dest, b []byte, fail func(error)) {
	m, err := sip.ParseDatagram(b)
	if err != nil {
		w.n.t.Errorf("bad message sent: %v\n%s", err, b)
		return
	}
	w.n.mu.Lock()
	u, l := w.n.uas[d.Addr.Addr()], w.n.layers[d.Addr]
	w.n.mu.Unlock()
	switch {
	case u != nil:
		u.mu.Lock()
		u.inbox = append(u.inbox, m)
		u.mu.Unlock()
	case l != nil:
		go l.HandleSIP(transport.Source{Network: "tcp", Remote: w.from, Local: d.Addr}, m)
	default:
		go fail(fmt.Errorf("no one at %v", d.Addr))
	}
}

type ua struct {
	n     *network
	t     *testing.T
	name  string
	addr  netip.AddrPort
	mu    sync.Mutex
	inbox []*sip.Message
}

func (n *network) ua(name, addr string) *ua {
	u := &ua{n: n, t: n.t, name: name, addr: netip.MustParseAddrPort(addr)}
	n.mu.Lock()
	n.uas[u.addr.Addr()] = u
	n.mu.Unlock()
	return u
}

// send delivers a message from u to the engine's layer at to.
func (u *ua) send(to netip.AddrPort, s string) {
	u.t.Helper()
	m, err := sip.ParseDatagram([]byte(s))
	if err != nil {
		u.t.Fatalf("%s: %v\n%s", u.name, err, s)
	}
	u.sendMsg(to, m)
}

func (u *ua) sendMsg(to netip.AddrPort, m *sip.Message) {
	u.n.mu.Lock()
	l := u.n.layers[to]
	u.n.mu.Unlock()
	l.HandleSIP(transport.Source{Network: "tcp", Remote: u.addr, Local: to}, m)
	synctest.Wait()
}

// next returns the oldest message received, skipping 100 Trying.
func (u *ua) next() *sip.Message {
	u.t.Helper()
	synctest.Wait()
	u.mu.Lock()
	defer u.mu.Unlock()
	for len(u.inbox) > 0 {
		m := u.inbox[0]
		u.inbox = u.inbox[1:]
		if m.StatusCode != 100 {
			return m
		}
	}
	u.t.Fatalf("%s: nothing received", u.name)
	return nil
}

func (u *ua) expect(what string) *sip.Message {
	u.t.Helper()
	m := u.next()
	got := m.Method
	if !m.IsRequest() {
		_, method, _ := m.CSeq()
		got = fmt.Sprintf("%d %s", m.StatusCode, method)
	}
	if got != what {
		u.t.Fatalf("%s: got %s, want %s\n%s", u.name, got, what, m.Bytes())
	}
	return m
}

func (u *ua) none() {
	u.t.Helper()
	synctest.Wait()
	u.mu.Lock()
	defer u.mu.Unlock()
	for _, m := range u.inbox {
		if m.StatusCode != 100 {
			u.t.Fatalf("%s: unexpected\n%s", u.name, m.Bytes())
		}
	}
	u.inbox = nil
}

// reply answers req as a UAS at u, with Contact u.
func (u *ua) reply(to netip.AddrPort, req *sip.Message, code int, tag, extra, body string) *sip.Message {
	r := sip.NewResponse(req, code, tag)
	if code > 100 && code < 300 {
		r.Add("Contact", "<sip:"+u.name+"@"+u.addr.String()+";transport=tcp>")
	}
	for _, line := range strings.Split(extra, "\r\n") {
		if name, v, ok := strings.Cut(line, ": "); ok {
			r.Add(name, v)
		}
	}
	r.Body = []byte(body)
	u.sendMsg(to, r)
	return r
}

type handler struct {
	mu     sync.Mutex
	route  func(*Incoming) Decision
	relay  func(c *Call, in, out *sip.Message, toward *Leg) int
	ended  []string
	tried  []string
	inside *Side
}

func (h *handler) Route(r *Incoming) Decision { return h.route(r) }
func (h *handler) Relay(c *Call, in, out *sip.Message, toward *Leg) int {
	if h.relay != nil {
		return h.relay(c, in, out, toward)
	}
	return 0
}
func (h *handler) Ended(c *Call, why string) {
	h.mu.Lock()
	h.ended = append(h.ended, why)
	h.mu.Unlock()
}

func (h *handler) endedWith() []string {
	synctest.Wait()
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.ended...)
}

type rig struct {
	t                 *testing.T
	n                 *network
	e                 *Engine
	h                 *handler
	inside, outside   *Side
	alice, bob, carol *ua
}

func tcp(a string) transport.Dest {
	return transport.Dest{Network: "tcp", Addr: netip.MustParseAddrPort(a)}
}

func newRig(t *testing.T) *rig {
	n := &network{t: t, layers: map[netip.AddrPort]*txn.Layer{}, uas: map[netip.Addr]*ua{}}
	r := &rig{t: t, n: n, h: &handler{}}
	r.e = New(Config{AckWait: 64 * timers.T1, Resolve: func(_ *Side, u sip.URI) []transport.Dest {
		port := u.Port
		if port == 0 {
			port = 5060
		}
		if u.Host == "pcscf.inner.example" {
			u.Host = "10.0.0.10"
		}
		a, err := netip.ParseAddr(u.Host)
		if err != nil {
			return nil
		}
		return []transport.Dest{{Network: "tcp", Addr: netip.AddrPortFrom(a, uint16(port))}}
	}}, r.h, slog.New(slog.DiscardHandler))
	side := func(name string, a netip.AddrPort) *Side {
		s := &Side{Name: name, Wire: wire{n, a}, Contact: "sip:" + a.String() + ";transport=tcp", Timers: timers}
		l, err := txn.New(txn.Config{SentBy: a, MaxTransactions: 100, ServerTimers: func(transport.Source) txn.Timers { return timers }},
			wire{n, a}, r.e.Core(s), slog.New(slog.DiscardHandler))
		if err != nil {
			t.Fatal(err)
		}
		s.Layer = l
		n.layers[a] = l
		return s
	}
	r.inside, r.outside = side("inside", inAddr), side("outside", outAddr)
	r.alice = n.ua("alice", "10.0.0.10:5060")
	r.bob = n.ua("bob", "10.0.0.20:5060")
	r.carol = n.ua("carol", "10.0.0.21:5060")
	// By default every call from the inside goes to bob on the outside.
	r.h.route = func(*Incoming) Decision {
		return Decision{Side: r.outside, Targets: []Target{{RequestURI: "sip:+15551234@10.0.0.20", Dests: []transport.Dest{tcp("10.0.0.20:5060")}}}}
	}
	return r
}

const sdp = "v=0\r\no=- 1 1 IN IP4 10.0.0.10\r\ns=-\r\nc=IN IP4 10.0.0.10\r\nt=0 0\r\nm=audio 4000 RTP/AVP 0\r\n"

// invite is alice's INVITE.
func invite(extra, body string) string {
	return "INVITE sip:+15551234@10.0.0.1 SIP/2.0\r\n" +
		"Via: SIP/2.0/TCP 10.0.0.10:5060;branch=z9hG4bKinv1\r\n" +
		"Record-Route: <sip:pcscf.inner.example;lr>\r\n" +
		"Max-Forwards: 69\r\n" +
		"From: <sip:+15550001@ims.example>;tag=alice1\r\n" +
		"To: <tel:+15551234>\r\n" +
		"Call-ID: alice-call@10.0.0.10\r\n" +
		"CSeq: 10 INVITE\r\n" +
		"Contact: <sip:alice@10.0.0.10:5060;transport=tcp>\r\n" +
		"P-Asserted-Identity: <sip:+15550001@ims.example>\r\n" +
		extra +
		"Content-Type: application/sdp\r\n" +
		fmt.Sprintf("Content-Length: %d\r\n\r\n", len(body)) + body
}

// inDialog builds a request of alice's dialog, toward the inside.
func inDialogReq(method string, cseq int, toTag, extra, body string) string {
	return method + " sip:10.0.0.1:5060;transport=tcp SIP/2.0\r\n" +
		"Via: SIP/2.0/TCP 10.0.0.10:5060;branch=z9hG4bK" + method + fmt.Sprint(cseq) + "\r\n" +
		"Max-Forwards: 70\r\n" +
		"From: <sip:+15550001@ims.example>;tag=alice1\r\n" +
		"To: <tel:+15551234>;tag=" + toTag + "\r\n" +
		"Call-ID: alice-call@10.0.0.10\r\n" +
		fmt.Sprintf("CSeq: %d %s\r\n", cseq, method) +
		extra +
		fmt.Sprintf("Content-Length: %d\r\n\r\n", len(body)) + body
}

// bobReq builds a request of bob's dialog toward the outside, from the
// INVITE bob received and his tag.
func bobReq(inv *sip.Message, method string, cseq int, extra, body string) string {
	from := tagOf(inv.Get("From"))
	return method + " sip:10.0.0.2:5060;transport=tcp SIP/2.0\r\n" +
		"Via: SIP/2.0/TCP 10.0.0.20:5060;branch=z9hG4bKbob" + method + fmt.Sprint(cseq) + "\r\n" +
		"Max-Forwards: 70\r\n" +
		"From: " + withoutTag(inv.Get("To")) + ";tag=bob1\r\n" +
		"To: " + withoutTag(inv.Get("From")) + ";tag=" + from + "\r\n" +
		"Call-ID: " + inv.Get("Call-ID") + "\r\n" +
		fmt.Sprintf("CSeq: %d %s\r\n", cseq, method) +
		extra +
		fmt.Sprintf("Content-Length: %d\r\n\r\n", len(body)) + body
}

// leaks checks the start line and header fields; the body (SDP) is the
// role's to change, with a media relay.
func leaks(t *testing.T, m *sip.Message, words ...string) {
	t.Helper()
	x := m.Clone()
	x.Body = nil
	b := string(x.Bytes())
	for _, w := range words {
		if strings.Contains(b, w) {
			t.Errorf("%q crossed:\n%s", w, b)
		}
	}
}

// answered sets up a confirmed call alice → bob and returns bob's INVITE
// and alice's 200.
func (r *rig) answered() (bInv, ok *sip.Message) {
	r.alice.send(inAddr, invite("", sdp))
	bInv = r.bob.expect("INVITE")
	r.bob.reply(outAddr, bInv, 200, "bob1", "Content-Type: application/sdp", sdp)
	ok = r.alice.expect("200 INVITE")
	r.alice.send(inAddr, inDialogReq("ACK", 10, tagOf(ok.Get("To")), "", ""))
	r.bob.expect("ACK")
	return bInv, ok
}

func TestBasicCall(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		defer r.e.Close()
		r.alice.send(inAddr, invite("", sdp))
		bInv := r.bob.expect("INVITE")
		// The B leg is its own dialog: nothing of alice's routing crosses.
		leaks(t, bInv, "10.0.0.10", "alice-call", "alice1", "pcscf.inner", "z9hG4bKinv1")
		if bInv.RequestURI != "sip:+15551234@10.0.0.20" || bInv.Get("Max-Forwards") != "68" {
			t.Errorf("Request-URI %q, Max-Forwards %q", bInv.RequestURI, bInv.Get("Max-Forwards"))
		}
		if bInv.Get("Contact") != "<sip:10.0.0.2:5060;transport=tcp>" || string(bInv.Body) != sdp ||
			bInv.Get("P-Asserted-Identity") != "<sip:+15550001@ims.example>" {
			t.Errorf("Contact, body or other header fields wrong:\n%s", bInv.Bytes())
		}
		if v, _ := bInv.TopVia(); v.Host != "10.0.0.2" || bInv.Count("Via") != 1 {
			t.Errorf("Via: %v", bInv.Get("Via"))
		}

		r.bob.reply(outAddr, bInv, 180, "bob1", "", "")
		ring := r.alice.expect("180 INVITE")
		leaks(t, ring, "10.0.0.20", "bob1", bInv.Get("Call-ID"))
		if ring.Get("Call-ID") != "alice-call@10.0.0.10" || ring.Get("Contact") != "<sip:10.0.0.1:5060;transport=tcp>" ||
			ring.Get("Record-Route") != "<sip:pcscf.inner.example;lr>" {
			t.Errorf("180:\n%s", ring.Bytes())
		}
		aTag := tagOf(ring.Get("To"))

		r.bob.reply(outAddr, bInv, 200, "bob1", "Content-Type: application/sdp", sdp)
		ok := r.alice.expect("200 INVITE")
		if tagOf(ok.Get("To")) != aTag || string(ok.Body) != sdp {
			t.Errorf("200:\n%s", ok.Bytes())
		}
		// No ACK from alice yet: bob's ACK waits, the 200 is resent.
		r.bob.none()
		time.Sleep(timers.T1 + time.Millisecond)
		r.alice.expect("200 INVITE")

		r.alice.send(inAddr, inDialogReq("ACK", 10, aTag, "", ""))
		ack := r.bob.expect("ACK")
		if n, _, _ := ack.CSeq(); n != 10 || ack.RequestURI != "sip:bob@10.0.0.20:5060;transport=tcp" || tagOf(ack.Get("To")) != "bob1" {
			t.Errorf("ACK:\n%s", ack.Bytes())
		}
		time.Sleep(10 * timers.T2)
		r.alice.none()

		r.alice.send(inAddr, inDialogReq("BYE", 11, aTag, "", ""))
		r.alice.expect("200 BYE")
		bye := r.bob.expect("BYE")
		leaks(t, bye, "10.0.0.10", "alice1", "alice-call", "z9hG4bKBYE")
		if n, _, _ := bye.CSeq(); n != 11 || bye.Get("Call-ID") != bInv.Get("Call-ID") {
			t.Errorf("BYE:\n%s", bye.Bytes())
		}
		if got := r.h.endedWith(); len(got) != 1 || !strings.Contains(got[0], "BYE") {
			t.Errorf("ended: %v", got)
		}
		if len(r.e.Calls()) != 0 {
			t.Errorf("calls left: %d", len(r.e.Calls()))
		}
	})
}

func TestByeFromB(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		defer r.e.Close()
		bInv, ok := r.answered()
		r.bob.send(outAddr, bobReq(bInv, "BYE", 1, "", ""))
		r.bob.expect("200 BYE")
		bye := r.alice.expect("BYE")
		if bye.RequestURI != "sip:alice@10.0.0.10:5060;transport=tcp" || bye.Get("Route") != "<sip:pcscf.inner.example;lr>" ||
			tagOf(bye.Get("From")) != tagOf(ok.Get("To")) || tagOf(bye.Get("To")) != "alice1" {
			t.Errorf("BYE to alice:\n%s", bye.Bytes())
		}
		if n, _, _ := bye.CSeq(); n != 1 {
			t.Errorf("our first CSeq on the A leg: %d", n)
		}
		if len(r.h.endedWith()) != 1 {
			t.Error("not ended once")
		}
		// A request on the ended dialog.
		r.bob.send(outAddr, bobReq(bInv, "INFO", 2, "", ""))
		r.bob.expect("481 INFO")
	})
}

func TestCancel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		defer r.e.Close()
		r.alice.send(inAddr, invite("", sdp))
		bInv := r.bob.expect("INVITE")
		r.bob.reply(outAddr, bInv, 180, "bob1", "", "")
		r.alice.expect("180 INVITE")
		r.alice.send(inAddr, strings.Replace(strings.Replace(invite("", ""), "INVITE sip", "CANCEL sip", 1), "10 INVITE", "10 CANCEL", 1))
		r.alice.expect("200 CANCEL")
		r.alice.expect("487 INVITE")
		cancel := r.bob.expect("CANCEL")
		if v1, _ := cancel.TopVia(); v1.Branch() != mustVia(bInv).Branch() {
			t.Error("CANCEL is not for bob's INVITE")
		}
		r.bob.reply(outAddr, cancel, 200, "bob1", "", "")
		r.bob.reply(outAddr, bInv, 487, "bob1", "", "")
		r.bob.expect("ACK") // the transaction's ACK for the 487
		if got := r.h.endedWith(); len(got) != 1 {
			t.Errorf("ended: %v", got)
		}
	})
}

func mustVia(m *sip.Message) sip.Via { v, _ := m.TopVia(); return v }

// A CANCEL before any provisional: none is sent until one comes (RFC 3261
// §9.1); a 200 that crosses it is acknowledged and ended.
func TestCancelCrossing2xx(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		defer r.e.Close()
		r.alice.send(inAddr, invite("", sdp))
		bInv := r.bob.expect("INVITE")
		r.alice.send(inAddr, strings.Replace(strings.Replace(invite("", ""), "INVITE sip", "CANCEL sip", 1), "10 INVITE", "10 CANCEL", 1))
		r.alice.expect("200 CANCEL")
		r.alice.expect("487 INVITE")
		r.bob.none()
		r.bob.reply(outAddr, bInv, 200, "bob1", "", sdp)
		r.bob.expect("ACK")
		r.bob.expect("BYE")
		r.alice.none()
		if got := r.h.endedWith(); len(got) != 1 {
			t.Errorf("ended: %v", got)
		}
	})
}

func TestFailover(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		defer r.e.Close()
		var tried []string
		r.h.route = func(*Incoming) Decision {
			return Decision{Side: r.outside, TryNext: func(code int) bool { return code == 408 },
				Tried: func(i, code int) { tried = append(tried, fmt.Sprint(i, ":", code)) },
				Targets: []Target{
					{Dests: []transport.Dest{tcp("10.0.0.20:5060")}, Wait: 2 * time.Second},
					{Dests: []transport.Dest{tcp("10.0.0.99:5060"), tcp("10.0.0.21:5060")}},
				}}
		}
		r.alice.send(inAddr, invite("", sdp))
		bInv := r.bob.expect("INVITE")
		time.Sleep(2*time.Second + time.Millisecond)
		// 10.0.0.99 is nobody: a transport error, then carol.
		cInv := r.carol.expect("INVITE")
		if cInv.Get("Call-ID") != bInv.Get("Call-ID") {
			t.Error("one B leg identity for all targets")
		}
		// bob answers late: acknowledged and ended.
		r.bob.reply(outAddr, bInv, 200, "bob1", "", sdp)
		r.bob.expect("ACK")
		r.bob.expect("BYE")
		r.alice.none()
		r.carol.reply(outAddr, cInv, 486, "carol1", "", "")
		r.carol.expect("ACK")
		busy := r.alice.expect("486 INVITE")
		leaks(t, busy, "carol1", "10.0.0.21")
		synctest.Wait()
		if strings.Join(tried, " ") != "0:0 1:486" {
			t.Errorf("tried: %v", tried)
		}
	})
}

func TestNoTarget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		defer r.e.Close()
		r.h.route = func(*Incoming) Decision {
			return Decision{Side: r.outside, Targets: []Target{{Dests: []transport.Dest{tcp("10.0.0.99:5060")}}}}
		}
		r.alice.send(inAddr, invite("", sdp))
		r.alice.expect("504 INVITE")
		r.h.route = func(*Incoming) Decision { return Decision{Reject: 403} }
		r.alice.send(inAddr, strings.Replace(invite("", sdp), "inv1", "inv2", 1))
		r.alice.expect("403 INVITE")
	})
}

func TestLateOffer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		defer r.e.Close()
		r.alice.send(inAddr, invite("", ""))
		bInv := r.bob.expect("INVITE")
		if len(bInv.Body) != 0 {
			t.Error("body appeared")
		}
		r.bob.reply(outAddr, bInv, 200, "bob1", "Content-Type: application/sdp", sdp)
		ok := r.alice.expect("200 INVITE")
		answer := strings.Replace(sdp, "4000", "5000", 1)
		r.alice.send(inAddr, inDialogReq("ACK", 10, tagOf(ok.Get("To")), "Content-Type: application/sdp\r\n", answer))
		ack := r.bob.expect("ACK")
		if string(ack.Body) != answer || ack.Get("Content-Type") != "application/sdp" {
			t.Errorf("ACK:\n%s", ack.Bytes())
		}
		// bob's 200 again: our ACK again.
		r.bob.sendMsg(outAddr, mustParse(t, string(bobOK(bInv))))
		r.bob.expect("ACK")
	})
}

func mustParse(t *testing.T, s string) *sip.Message {
	m, err := sip.ParseDatagram([]byte(s))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func bobOK(bInv *sip.Message) []byte {
	r := sip.NewResponse(bInv, 200, "bob1")
	r.Add("Contact", "<sip:bob@10.0.0.20:5060;transport=tcp>")
	return r.Bytes()
}

func TestReliableProvisional(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		defer r.e.Close()
		r.alice.send(inAddr, invite("Supported: 100rel\r\n", sdp))
		bInv := r.bob.expect("INVITE")
		if bInv.Get("Supported") != "100rel" {
			t.Error("Supported did not cross")
		}
		r.bob.reply(outAddr, bInv, 183, "bob1", "Require: 100rel\r\nRSeq: 7\r\nContent-Type: application/sdp", sdp)
		p := r.alice.expect("183 INVITE")
		if p.Get("RSeq") != "1" || p.Get("Require") != "100rel" {
			t.Errorf("183:\n%s", p.Bytes())
		}
		// Not PRACKed yet: resent (RFC 3262 §3).
		time.Sleep(timers.T1 + time.Millisecond)
		r.alice.expect("183 INVITE")
		// bob's 183 again is not a new one.
		r.bob.reply(outAddr, bInv, 183, "bob1", "Require: 100rel\r\nRSeq: 7\r\nContent-Type: application/sdp", sdp)
		r.alice.none()

		aTag := tagOf(p.Get("To"))
		r.alice.send(inAddr, inDialogReq("PRACK", 11, aTag, "RAck: 1 10 INVITE\r\n", ""))
		pr := r.bob.expect("PRACK")
		if pr.Get("RAck") != "7 10 INVITE" || pr.RequestURI != "sip:bob@10.0.0.20:5060;transport=tcp" {
			t.Errorf("PRACK:\n%s", pr.Bytes())
		}
		r.bob.reply(outAddr, pr, 200, "bob1", "", "")
		r.alice.expect("200 PRACK")
		time.Sleep(10 * timers.T2)
		r.alice.none()
		// A PRACK for nothing.
		r.alice.send(inAddr, inDialogReq("PRACK", 12, aTag, "RAck: 9 10 INVITE\r\n", ""))
		r.alice.expect("481 PRACK")
	})
}

func TestReinvite(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		defer r.e.Close()
		bInv, ok := r.answered()
		aTag := tagOf(ok.Get("To"))
		r.bob.send(outAddr, bobReq(bInv, "INVITE", 1, "Contact: <sip:bob@10.0.0.20:5070;transport=tcp>\r\nContent-Type: application/sdp\r\n", sdp))
		re := r.alice.expect("INVITE")
		leaks(t, re, "10.0.0.20", "bob1", "z9hG4bKbob", bInv.Get("Call-ID"))
		if n, _, _ := re.CSeq(); n != 1 || tagOf(re.Get("From")) != aTag || string(re.Body) != sdp {
			t.Errorf("re-INVITE:\n%s", re.Bytes())
		}
		// Glare from alice's side.
		r.alice.send(inAddr, inDialogReq("INVITE", 11, aTag, "Contact: <sip:alice@10.0.0.10:5060;transport=tcp>\r\n", ""))
		r.alice.expect("491 INVITE")
		r.alice.reply(inAddr, re, 200, "", "Content-Type: application/sdp", sdp)
		r.bob.expect("200 INVITE")
		r.bob.send(outAddr, bobReq(bInv, "ACK", 1, "", ""))
		ack := r.alice.expect("ACK")
		if n, _, _ := ack.CSeq(); n != 1 {
			t.Errorf("ACK CSeq %d", n)
		}
		// bob's new Contact is used from now on (target refresh).
		r.alice.send(inAddr, inDialogReq("INFO", 12, aTag, "", ""))
		info := r.bob.expect("INFO")
		if info.RequestURI != "sip:bob@10.0.0.20:5070;transport=tcp" {
			t.Errorf("target not refreshed: %s", info.RequestURI)
		}
		r.bob.reply(outAddr, info, 200, "", "", "")
		r.alice.expect("200 INFO")
		// An older CSeq.
		r.alice.send(inAddr, inDialogReq("INFO", 5, aTag, "", ""))
		r.alice.expect("500 INFO")
	})
}

func TestNoAck(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		defer r.e.Close()
		r.alice.send(inAddr, invite("", sdp))
		bInv := r.bob.expect("INVITE")
		r.bob.reply(outAddr, bInv, 200, "bob1", "", sdp)
		r.alice.expect("200 INVITE")
		time.Sleep(64 * timers.T1)
		synctest.Wait()
		r.bob.expect("ACK")
		r.bob.expect("BYE")
		var byes int
		for {
			r.alice.mu.Lock()
			n := len(r.alice.inbox)
			r.alice.mu.Unlock()
			if n == 0 {
				break
			}
			if m := r.alice.next(); m.Method == "BYE" {
				byes++
			}
		}
		if byes != 1 {
			t.Errorf("BYE to alice: %d", byes)
		}
		if got := r.h.endedWith(); len(got) != 1 || got[0] != "no ACK" {
			t.Errorf("ended: %v", got)
		}
	})
}

func TestForking(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		defer r.e.Close()
		r.alice.send(inAddr, invite("", sdp))
		bInv := r.bob.expect("INVITE")
		r.bob.reply(outAddr, bInv, 180, "fork1", "", "")
		r.bob.reply(outAddr, bInv, 180, "fork2", "", "")
		t1 := tagOf(r.alice.expect("180 INVITE").Get("To"))
		t2 := tagOf(r.alice.expect("180 INVITE").Get("To"))
		if t1 == t2 {
			t.Fatal("one A tag for two forks")
		}
		r.bob.reply(outAddr, bInv, 200, "fork2", "", sdp)
		ok := r.alice.expect("200 INVITE")
		if tagOf(ok.Get("To")) != t2 {
			t.Error("200 not on fork 2's A dialog")
		}
		r.bob.reply(outAddr, bInv, 200, "fork1", "", sdp)
		ack := r.bob.expect("ACK")
		bye := r.bob.expect("BYE")
		if tagOf(ack.Get("To")) != "fork1" || tagOf(bye.Get("To")) != "fork1" {
			t.Error("fork 1 not ended")
		}
		r.alice.send(inAddr, inDialogReq("ACK", 10, t2, "", ""))
		if tagOf(r.bob.expect("ACK").Get("To")) != "fork2" {
			t.Error("ACK not to fork 2")
		}
	})
}

func TestDigest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		defer r.e.Close()
		r.h.route = func(*Incoming) Decision {
			return Decision{Side: r.outside, Targets: []Target{{RequestURI: "sip:+15551234@carrier.example",
				Dests: []transport.Dest{tcp("10.0.0.20:5060")}, Auth: &Credentials{User: "trunk1", Password: "secret"}}}}
		}
		r.alice.send(inAddr, invite("Authorization: Digest username=\"alice\"\r\n", sdp))
		bInv := r.bob.expect("INVITE")
		if bInv.Get("Authorization") != "" {
			t.Error("alice's credentials crossed")
		}
		r.bob.reply(outAddr, bInv, 407, "bob1", `Proxy-Authenticate: Digest realm="carrier.example", nonce="abc", qop="auth", algorithm=MD5`, "")
		r.bob.expect("ACK")
		again := r.bob.expect("INVITE")
		n1, _, _ := bInv.CSeq()
		n2, _, _ := again.CSeq()
		if n2 != n1+1 || again.Get("Call-ID") != bInv.Get("Call-ID") || tagOf(again.Get("From")) != tagOf(bInv.Get("From")) {
			t.Errorf("retry:\n%s", again.Bytes())
		}
		v := again.Get("Proxy-Authorization")
		get := func(n string) string { return sip.DigestGet(v, n) }
		want := sip.DigestMD5("trunk1", "carrier.example", []byte("secret"), "INVITE", "sip:+15551234@carrier.example",
			"abc", get("nc"), get("cnonce"), "auth")
		if get("response") != want || get("username") != "trunk1" || get("uri") != "sip:+15551234@carrier.example" {
			t.Errorf("credentials: %s", v)
		}
		// A second challenge is passed back.
		r.bob.reply(outAddr, again, 407, "bob1", `Proxy-Authenticate: Digest realm="carrier.example", nonce="def"`, "")
		r.bob.expect("ACK")
		back := r.alice.expect("407 INVITE")
		if back.Get("Proxy-Authenticate") != "" {
			t.Error("the peer's challenge crossed to the caller")
		}
		_ = back
	})
}

func TestOutsideDialog(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		defer r.e.Close()
		msg := strings.NewReplacer("INVITE sip", "MESSAGE sip", "10 INVITE", "10 MESSAGE", "application/sdp", "text/plain").Replace(invite("", "hello"))
		r.alice.send(inAddr, msg)
		bm := r.bob.expect("MESSAGE")
		if string(bm.Body) != "hello" || bm.Get("Contact") != "" {
			t.Errorf("MESSAGE:\n%s", bm.Bytes())
		}
		r.bob.reply(outAddr, bm, 202, "bob1", "", "")
		got := r.alice.expect("202 MESSAGE")
		leaks(t, got, "10.0.0.20", "bob1")
		// A request for no dialog.
		r.alice.send(inAddr, inDialogReq("BYE", 3, "nothing", "", ""))
		r.alice.expect("481 BYE")
		if got := r.h.endedWith(); len(got) != 1 {
			t.Errorf("ended: %v", got)
		}
	})
}

func TestRelease(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		defer r.e.Close()
		r.answered()
		calls := r.e.Calls()
		if len(calls) != 1 || !calls[0].Info().Confirmed {
			t.Fatalf("calls: %v", calls)
		}
		calls[0].Release("operator")
		r.alice.expect("BYE")
		r.bob.expect("BYE")
		if got := r.h.endedWith(); len(got) != 1 || got[0] != "operator" {
			t.Errorf("ended: %v", got)
		}
	})
}
