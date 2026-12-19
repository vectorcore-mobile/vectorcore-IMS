package pcscf

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"vectorcore-ims/internal/proxy"
	"vectorcore-ims/internal/resolve"
	"vectorcore-ims/internal/sip"
	"vectorcore-ims/internal/transport"
	"vectorcore-ims/internal/txn"
)

const (
	home  = "ims.mnc001.mcc001.3gppnetwork.org"
	scscf = "sip:orig@scscf." + home + ":5060;lr"
)

var (
	self   = netip.MustParseAddrPort("198.18.25.50:5060")
	icscf1 = netip.MustParseAddrPort("198.18.25.51:5060")
	icscf2 = netip.MustParseAddrPort("198.18.25.53:5060")
	sAddr  = netip.MustParseAddrPort("198.18.25.52:5060")
	phone  = netip.MustParseAddrPort("198.18.3.50:5060")
	timers = txn.Timers{T1: 500 * time.Millisecond, T2: 4 * time.Second, T4: 5 * time.Second, D: 33 * time.Second}
)

type names struct{}

func (names) LookupSRV(_ context.Context, _, _, n string) (string, []*net.SRV, error) {
	switch n {
	case "_sip._udp.entry.example":
		return "", []*net.SRV{{Target: "i1.", Port: 5060}, {Target: "i2.", Port: 5060}}, nil
	case "_sip._udp.untrusted.example":
		return "", []*net.SRV{{Target: "evil.", Port: 5060}}, nil
	}
	return "", nil, errors.New("none")
}
func (names) LookupNAPTR(_ context.Context, n string) ([]resolve.NAPTR, error) {
	switch n {
	case "entry.example", "untrusted.example":
		return []resolve.NAPTR{{Order: 1, Flags: "s", Service: "SIP+D2U", Replacement: "_sip._udp." + n}}, nil
	}
	return nil, nil
}

func (names) LookupNetIP(_ context.Context, _, h string) ([]netip.Addr, error) {
	if h == "scscf."+home {
		return []netip.Addr{sAddr.Addr()}, nil
	}
	if a, ok := map[string]netip.Addr{"i1": icscf1.Addr(), "i2": icscf2.Addr(), "evil": netip.MustParseAddr("203.0.113.7")}[h]; ok {
		return []netip.Addr{a}, nil
	}
	return nil, errors.New("none")
}

type sent struct {
	d transport.Dest
	m *sip.Message
}

type rig struct {
	t    *testing.T
	p    *PCSCF
	l    *txn.Layer
	mu   sync.Mutex
	out  []sent
	mark int
	pani string // P-Access-Network-Info of the REGISTER that register sends; "" as captured
}

func (r *rig) Send(d transport.Dest, b []byte, _ func(error)) {
	m, err := sip.ParseDatagram(b)
	if err != nil {
		r.t.Errorf("we sent something unreadable: %v", err)
		return
	}
	r.mu.Lock()
	r.out = append(r.out, sent{d, m})
	r.mu.Unlock()
}

func newRig(t *testing.T, change func(*Settings)) *rig {
	r := &rig{t: t}
	set := Settings{Addr: self, Host: "pcscf." + home, VisitedNetwork: home, IOI: home,
		ICSCF: []netip.AddrPort{icscf1, icscf2}, Core: []netip.Addr{sAddr.Addr()},
		RouteMismatch: routeReject, Timers: timers, DNSTimeout: time.Second,
		Emergency: Emergency{Numbers: map[string]string{"911": "urn:service:sos"}, URNs: []string{"urn:service:sos", "urn:service:sos.police"},
			Reason: "no emergency calls here", RxNoAnswer: rxContinue, N5NoAnswer: rxContinue}}
	if change != nil {
		change(&set)
	}
	log := slog.New(slog.DiscardHandler)
	var err error
	if r.p, err = New(set, names{}, log); err != nil {
		t.Fatal(err)
	}
	px, err := proxy.New(proxy.Config{TimerC: 181 * time.Second, Schemes: []string{"sip", "tel", "urn"}}, r.p, log)
	if err != nil {
		t.Fatal(err)
	}
	if r.l, err = txn.New(txn.Config{SentBy: self, MaxTransactions: 1000,
		ServerTimers: func(transport.Source) txn.Timers { return timers }}, r, r.p, log); err != nil {
		t.Fatal(err)
	}
	px.Attach(r.l, r)
	r.p.Attach(r.l, px, r)
	return r
}

// in delivers a message and returns what we sent because of it.
func (r *rig) in(from netip.AddrPort, network string, m *sip.Message) []sent {
	r.p.HandleSIP(transport.Source{Network: network, Remote: from, Local: self}, m)
	synctest.Wait()
	return r.take()
}

func (r *rig) take() []sent {
	r.mu.Lock()
	defer r.mu.Unlock()
	o := r.out[r.mark:]
	r.mark = len(r.out)
	return o
}

// to returns the only message sent to a, without 100 Trying.
func (r *rig) to(list []sent, a netip.AddrPort) *sip.Message {
	r.t.Helper()
	var found *sip.Message
	for _, s := range list {
		if s.d.Addr == a && s.m.StatusCode != 100 {
			if found != nil {
				r.t.Fatalf("more than one message to %s", a)
			}
			found = s.m
		}
	}
	if found == nil {
		r.t.Fatalf("nothing sent to %s (%d messages)", a, len(list))
	}
	return found
}

func answer(req *sip.Message, code int, extra ...string) *sip.Message {
	m := sip.NewResponse(req, code, "far")
	rr, _ := req.List("Record-Route")
	if len(rr) > 0 && code > 100 && code < 300 {
		m.SetList("Record-Route", rr)
	}
	for i := 0; i < len(extra); i += 2 {
		m.Set(extra[i], extra[i+1])
	}
	return m
}

// ngPort is rtpengine's control port in captures; load gives nil for those frames.
const ngPort = 2223

func load(t *testing.T, name string) (out []*sip.Message, src []netip.AddrPort, network []string) {
	t.Helper()
	b, err := os.ReadFile("../../testdata/pcaps/" + name)
	if err != nil {
		t.Fatal(err)
	}
	for b = b[24:]; len(b) >= 16; {
		n := int(binary.LittleEndian.Uint32(b[8:]))
		ip := b[16 : 16+n]
		b = b[16+n:]
		data, nw := ip[28:], "udp"
		if ip[9] == 6 {
			data, nw = ip[40:], "tcp"
		}
		var m *sip.Message
		if ports := []uint16{binary.BigEndian.Uint16(ip[20:22]), binary.BigEndian.Uint16(ip[22:24])}; !slices.Contains(ports, ngPort) {
			var err error
			if m, err = sip.ParseDatagram(data); err != nil {
				t.Fatal(err)
			}
		}
		a, _ := netip.AddrFromSlice(ip[12:16])
		out, src, network = append(out, m), append(src, netip.AddrPortFrom(a, binary.BigEndian.Uint16(ip[20:22]))), append(network, nw)
	}
	return
}

// register plays frames 1-12 of the capture through r.
func (r *rig) register() {
	r.t.Helper()
	msgs, _, _ := load(r.t, "volte-iphone-mo-remote-bye.pcap")
	first := r.to(r.in(phone, "udp", msgs[0]), icscf1)
	if digestGet(first.Get("Authorization"), "integrity-protected") != "" {
		r.t.Error("first REGISTER marked")
	}
	challenge := msgs[4].Clone()
	v, _ := first.List("Via")
	challenge.SetList("Via", v)
	c := r.to(r.in(icscf1, "udp", challenge), phone)
	if c.StatusCode != 401 || strings.Contains(c.Get("WWW-Authenticate"), "ck=") || strings.Contains(c.Get("WWW-Authenticate"), "ik=") ||
		digestGet(c.Get("WWW-Authenticate"), "nonce") == "" {
		r.t.Errorf("challenge: %s", c.Bytes())
	}
	if r.pani != "" {
		msgs[6].Set("P-Access-Network-Info", r.pani)
	}
	second := r.to(r.in(phone, "udp", msgs[6]), icscf1)
	if digestGet(second.Get("Authorization"), "integrity-protected") != "ip-assoc-pending" {
		r.t.Error("second REGISTER not marked")
	}
	for _, h := range [][2]string{{"Require", "path"}, {"P-Visited-Network-ID", home}} {
		if second.Get(h[0]) != h[1] {
			r.t.Errorf("%s: %q", h[0], second.Get(h[0]))
		}
	}
	if !strings.Contains(second.Get("P-Charging-Vector"), "orig-ioi="+type1IOI(home)) || !strings.Contains(second.Get("Path"), ";lr;ob>") ||
		first.Get("Path") != second.Get("Path") {
		r.t.Errorf("REGISTER: %s", second.Bytes())
	}
	ok := msgs[10].Clone()
	v, _ = second.List("Via")
	ok.SetList("Via", v)
	if r.to(r.in(icscf1, "tcp", ok), phone).StatusCode != 200 {
		r.t.Error("no 200")
	}
	if n, _ := r.p.Counts(); n != 1 {
		r.t.Fatalf("%d registrations", n)
	}
}

func (r *rig) path() string {
	return "<sip:" + r.p.store.source(at(phone)).token + "@" + self.String() + ";lr>"
}

// Replays the captured registration, subscription and outgoing call.
// pcap: testdata/pcaps/volte-iphone-mo-remote-bye.pcap frames 1-33
func TestReplayCapture(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, nil)
		r.register()
		msgs, _, _ := load(t, "volte-iphone-mo-remote-bye.pcap")
		sub := r.to(r.in(phone, "udp", msgs[12]), sAddr)
		const id = "<sip:+00002940266@" + home + ">"
		if sub.Get("P-Asserted-Identity") != id || sub.Count("P-Preferred-Identity") != 0 || sub.Get("Route") != "<"+scscf+">" {
			t.Errorf("SUBSCRIBE: %s", sub.Bytes())
		}
		if r.to(r.in(sAddr, "udp", answer(sub, 200, "Expires", "86400")), phone).Count("P-Charging-Vector") != 0 {
			t.Error("charging header reached the phone")
		}
		inv := r.to(r.in(phone, "tcp", msgs[19]), sAddr)
		if inv.Get("P-Asserted-Identity") != id || !strings.Contains(inv.Get("P-Charging-Vector"), "icid-value=") {
			t.Errorf("INVITE: %s", inv.Bytes())
		}
		ok := answer(inv, 200, "Contact", "<sip:198.18.25.105:5060>")
		ok.Prepend("Record-Route", "<sip:mo@198.18.25.52;lr>")
		out := r.to(r.in(sAddr, "tcp", ok), phone)
		if _, d := r.p.Counts(); d != 2 {
			t.Errorf("%d dialogs, want 2", d)
		}
		ack := msgs[27].Clone()
		rr, _ := uris(out, "Record-Route")
		ack.SetList("Route", bracket([]string{rr[1], rr[0]}))
		ack.Set("To", out.Get("To"))
		fwd := r.to(r.in(phone, "tcp", ack), sAddr)
		if fwd.Method != "ACK" || fwd.Get("Route") != "<sip:mo@198.18.25.52;lr>" {
			t.Errorf("ACK: %s", fwd.Bytes())
		}
		bye := msgs[29].Clone()
		bye.SetList("Route", bracket([]string{rr[1]}))
		bye.Set("From", out.Get("To"))
		b := r.to(r.in(sAddr, "udp", bye), phone)
		r.in(phone, "udp", sip.NewResponse(b, 200, "x"))
		if _, d := r.p.Counts(); d != 1 {
			t.Errorf("%d dialogs after BYE, want the subscription", d)
		}
		time.Sleep(time.Hour) // the registration was for 3240 s
		if n, d := r.p.Counts(); n != 0 || d != 0 {
			t.Errorf("left behind: %d %d", n, d)
		}
	})
}

// pcap: testdata/pcaps/volte-iphone-nokia-calls.pcap frames 28-40
func TestReplayIncomingCall(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, nil)
		r.register()
		msgs, _, _ := load(t, "volte-iphone-nokia-calls.pcap")
		inv := msgs[27].Clone()
		inv.Set("Route", r.path())
		inv.Set("P-Charging-Vector", "icid-value=abc;orig-ioi=other")
		inv.Set("P-Called-Party-ID", "<sip:+00002940266@"+home+">")
		to := r.to(r.in(sAddr, "udp", inv), phone)
		if to.Count("P-Charging-Vector") != 0 || to.Count("Route") != 0 {
			t.Errorf("to the phone: %s", to.Bytes())
		}
		ok := answer(to, 200, "P-Asserted-Identity", "<sip:faked@x>", "P-Charging-Vector", "icid-value=fake")
		ok.Set("To", to.Get("To")+";tag=ue")
		back := r.to(r.in(phone, "udp", ok), sAddr)
		if back.Get("P-Asserted-Identity") != "<sip:+00002940266@"+home+">" ||
			back.Get("P-Charging-Vector") != "icid-value=abc;orig-ioi=other;term-ioi="+type1IOI(home) {
			t.Errorf("to the S-CSCF: %s", back.Bytes())
		}
		rr, _ := uris(to, "Record-Route")
		bye := msgs[36].Clone()
		bye.Set("From", back.Get("To"))
		bye.SetList("Route", bracket(rr))
		b := r.to(r.in(phone, "udp", bye), sAddr)
		if b.Method != "BYE" || !strings.Contains(b.Get("P-Charging-Vector"), "icid-value=abc;") || b.Count("P-Preferred-Identity") != 0 {
			t.Errorf("BYE: %s", b.Bytes())
		}
		r.in(sAddr, "udp", sip.NewResponse(b, 200, "x"))
		if _, d := r.p.Counts(); d != 0 {
			t.Errorf("%d dialogs left", d)
		}
	})
}

func request(method, from string, extra ...string) *sip.Message {
	m, err := sip.ParseDatagram([]byte(fmt.Sprintf("%s sip:b@%s SIP/2.0\r\nVia: SIP/2.0/UDP %s;rport;branch=%s\r\nFrom: <sip:a@x>;tag=1\r\n"+
		"To: <sip:b@x>\r\nCall-ID: %s\r\nCSeq: 1 %s\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n", method, home, from, sip.NewBranch(), sip.NewTag(), method)))
	if err != nil {
		panic(err)
	}
	for i := 0; i < len(extra); i += 2 {
		m.Set(extra[i], extra[i+1])
	}
	return m
}

func TestUnregisteredIsSilent(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, nil)
		for _, m := range []string{"INVITE", "MESSAGE", "BYE", "ACK", "CANCEL", "OPTIONS"} {
			if out := r.in(phone, "udp", request(m, phone.String())); len(out) != 0 {
				t.Errorf("%s answered", m)
			}
		}
		if r.p.Discarded.Load() != 6 {
			t.Error("not counted")
		}
	})
}

func TestForgedRequests(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, nil)
		r.register()
		check := func(name string, m *sip.Message, code int) {
			t.Helper()
			if got := r.to(r.in(phone, "udp", m), phone).StatusCode; got != code {
				t.Errorf("%s: %d, want %d", name, got, code)
			}
		}
		check("no Route", request("MESSAGE", phone.String()), 400)
		check("other Route", request("MESSAGE", phone.String(), "Route", "<sip:198.18.25.99;lr>"), 400)
		check("unknown dialog", request("BYE", phone.String(), "To", "<sip:b@x>;tag=9"), 403)
		m := request("MESSAGE", phone.String(), "Route", "<"+scscf+">", "P-Asserted-Identity", "<sip:boss@"+home+">",
			"P-Preferred-Identity", "<sip:boss@"+home+">", "P-Charging-Vector", "icid-value=x",
			"P-Access-Network-Info", "3GPP-E-UTRAN-FDD;network-provided")
		f := r.to(r.in(phone, "udp", m), sAddr)
		if f.Get("P-Asserted-Identity") != "<sip:+00002940266@"+home+">" || strings.Contains(f.Get("P-Charging-Vector"), "=x;") || f.Count("P-Access-Network-Info") != 0 {
			t.Errorf("forged headers passed: %s", f.Bytes())
		}
	})
}

func TestRouteReplaced(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, func(s *Settings) { s.RouteMismatch = routeReplace })
		r.register()
		f := r.to(r.in(phone, "udp", request("MESSAGE", phone.String(), "Route", "<sip:198.18.25.99;lr>")), sAddr)
		if f.Get("Route") != "<"+scscf+">" {
			t.Error(f.Get("Route"))
		}
	})
}

func TestIncomingForNobody(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, nil)
		if c := r.to(r.in(sAddr, "udp", request("MESSAGE", sAddr.String(), "Route", "<sip:term@198.18.25.50;lr>")), sAddr).StatusCode; c != 404 {
			t.Error(c)
		}
	})
}

func registerRequest(extra ...string) *sip.Message {
	return request("REGISTER", phone.String(), append([]string{"Contact", "<sip:198.18.3.50:5060>", "To", "<sip:a@" + home + ">",
		"Authorization", `Digest username="000000007666793@` + home + `", realm="x", nonce="", response=""`}, extra...)...)
}

func TestRegisterFailover(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, nil)
		m := r.to(r.in(phone, "udp", registerRequest()), icscf1)
		if r.to(r.in(icscf1, "udp", answer(m, 480)), icscf2).Method != "REGISTER" {
			t.Error("no second I-CSCF")
		}
		time.Sleep(time.Minute) // the second says nothing
		got := 0
		for _, s := range r.take() {
			if s.d.Addr == phone && s.m.StatusCode >= 200 {
				got = s.m.StatusCode
			}
		}
		if got != 504 {
			t.Errorf("phone got %d, want 504", got)
		}
	})
}

func TestDeregister(t *testing.T) {
	for _, contact := range []string{"<sip:198.18.3.50:5060>;expires=0", "*"} {
		synctest.Test(t, func(t *testing.T) {
			r := newRig(t, nil)
			r.register()
			route := r.path()
			m := r.to(r.in(phone, "udp", registerRequest("Contact", contact, "Expires", "0")), icscf1)
			if digestGet(m.Get("Authorization"), "integrity-protected") != "ip-assoc-yes" {
				t.Error("not marked as registered")
			}
			extra := []string{}
			if contact != "*" {
				extra = []string{"Contact", "<sip:198.18.3.50:5060>;expires=0"}
			}
			r.in(icscf1, "udp", answer(m, 200, extra...))
			if c := r.to(r.in(sAddr, "udp", request("MESSAGE", sAddr.String(), "Route", route)), sAddr).StatusCode; c != 404 {
				t.Errorf("still reachable: %d", c)
			}
			time.Sleep(time.Minute)
			if n, _ := r.p.Counts(); n != 0 {
				t.Error("still there")
			}
		})
	}
}

func TestServerErrorEndsRegistration(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, nil)
		r.register()
		m := r.to(r.in(phone, "udp", registerRequest()), icscf1)
		r.in(icscf1, "udp", answer(m, 500))
		if n, _ := r.p.Counts(); n != 0 {
			t.Error("kept after 500")
		}
	})
}

func TestFailedCallLeavesNothing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, nil)
		r.register()
		inv := r.to(r.in(phone, "udp", request("INVITE", phone.String(), "Route", "<"+scscf+">", "Contact", "<sip:198.18.3.50>")), sAddr)
		r.in(sAddr, "udp", answer(inv, 486))
		if _, d := r.p.Counts(); d != 0 {
			t.Error("dialog left")
		}
	})
}

func TestSecAgreeRefused(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, nil)
		if c := r.to(r.in(phone, "udp", registerRequest("Proxy-Require", "sec-agree")), phone).StatusCode; c != 420 {
			t.Error(c)
		}
	})
}

func FuzzHeaders(f *testing.F) {
	f.Add(`Digest realm="x", ck="1", ik="2"`)
	f.Add(`Digest ck=1`)
	f.Fuzz(func(t *testing.T, v string) {
		if strings.ContainsAny(v, "\r\n") {
			return
		}
		out := digestWithout(v, "ck", "ik")
		if digestGet(out, "ck") != "" || digestGet(out, "ik") != "" {
			t.Errorf("%q -> %q", v, out)
		}
		hasParam(v, "x")
		phoneIdentity(nil, v)
	})
}

// TS 24.229 §4.4.5, RFC 6050 §5.1.2 — P-Asserted-Service crosses the edge of
// the trust domain in neither direction; P-Preferred-Service is passed on.
func TestAssertedService(t *testing.T) {
	const mmtel = "urn:urn-7:3gpp-service.ims.icsi.mmtel"
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, emergencyOn)
		r.register()
		for _, method := range []string{"INVITE", "MESSAGE"} {
			f := r.to(r.in(phone, "udp", request(method, phone.String(), "Route", "<"+scscf+">", "Contact", "<sip:198.18.3.50>",
				"P-Asserted-Service", mmtel, "P-Preferred-Service", mmtel)), sAddr)
			if f.Count("P-Asserted-Service") != 0 || f.Get("P-Preferred-Service") != mmtel {
				t.Errorf("%s from the phone: %s", method, f.Bytes())
			}
			to := r.to(r.in(sAddr, "udp", request(method, sAddr.String(), "Route", r.path(), "Contact", "<sip:b@198.18.9.9>",
				"P-Asserted-Service", mmtel)), phone)
			if to.Method != method || to.Count("P-Asserted-Service") != 0 {
				t.Errorf("%s to the phone: %s", method, to.Bytes())
			}
		}
		if f := r.to(sosCall(r, "urn:service:sos", "P-Asserted-Service", mmtel), ecscf1); f.Count("P-Asserted-Service") != 0 {
			t.Errorf("emergency call: %s", f.Bytes())
		}
	})
}

// A phone can not use us to send to any address it likes.
func TestOnlyCoreIsReached(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, nil)
		r.register()
		inv := r.to(r.in(phone, "udp", request("INVITE", phone.String(), "Route", "<"+scscf+">", "Contact", "<sip:198.18.3.50>")), sAddr)
		out := r.to(r.in(sAddr, "udp", answer(inv, 200, "Contact", "<sip:203.0.113.7>")), phone)
		rr, _ := uris(out, "Record-Route")
		bye := request("BYE", phone.String(), "To", out.Get("To"), "Call-ID", out.Get("Call-ID"), "CSeq", "2 BYE")
		bye.SetList("Route", bracket(rr))
		bye.RequestURI = "sip:203.0.113.7"
		if c := r.to(r.in(phone, "udp", bye), phone).StatusCode; c != 500 {
			t.Errorf("got %d, want 500", c)
		}
	})
}

func dnsMode(host string) func(*Settings) {
	return func(s *Settings) {
		s.ICSCF, s.ICSCFURI = nil, "sip:"+host
		s.Core = append(s.Core, icscf1.Addr(), icscf2.Addr())
	}
}

func TestICSCFFromDNS(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, dnsMode("entry.example"))
		r.register()
		m := r.to(r.in(phone, "udp", registerRequest()), icscf1)
		if r.to(r.in(icscf1, "udp", answer(m, 480)), icscf2).Method != "REGISTER" {
			t.Error("no second I-CSCF")
		}
	})
}

// DNS does not decide whom we trust.
func TestUntrustedICSCF(t *testing.T) {
	for _, host := range []string{"untrusted.example", "unknown.example"} {
		synctest.Test(t, func(t *testing.T) {
			r := newRig(t, dnsMode(host))
			if c := r.to(r.in(phone, "udp", registerRequest()), phone).StatusCode; c != 504 {
				t.Errorf("%s: %d, want 504", host, c)
			}
		})
	}
}

func TestOneWayToFindICSCF(t *testing.T) {
	for name, change := range map[string]func(*Settings){
		"both":    func(s *Settings) { s.ICSCFURI = "sip:entry.example" },
		"neither": func(s *Settings) { s.ICSCF = nil },
		"not sip": func(s *Settings) { s.ICSCF, s.ICSCFURI = nil, "tel:+1" },
	} {
		s := *newRig(t, nil).p.cfg()
		change(&s)
		if s.Validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// An E-CSCF outside ims.core is refused only when emergency calls are on.
func TestECSCFNotInCore(t *testing.T) {
	s := *newRig(t, nil).p.cfg()
	s.Emergency.ECSCF = []string{"sip:192.0.2.70;lr"}
	s.Emergency.Enabled = true
	if s.Validate() == nil {
		t.Error("enabled: accepted")
	}
	s.Emergency.Enabled = false
	if err := s.Validate(); err != nil {
		t.Errorf("disabled: %v", err)
	}
}

// A Nokia 225 registers over UDP port 5060 and then calls over TCP from another
// port. TS 33.203 §N.2.1.1 NOTE 5, §N.2.1.2.
func TestOtherPort(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, nil)
		r.register()
		other := netip.AddrPortFrom(phone.Addr(), 1025)
		msgs, _, _ := load(t, "volte-iphone-mo-remote-bye.pcap")
		inv := r.to(r.in(other, "tcp", msgs[19]), sAddr)
		r.to(r.in(sAddr, "tcp", answer(inv, 180)), phone) // no TCP connection in this rig: sent to the Via (RFC 3261 §18.2.2)
		// A renewal from that port belongs to the same registration.
		reg := r.p.store.source(at(phone))
		again := msgs[6].Clone()
		again.Set("CSeq", "9 REGISTER")
		again.Set("Via", "SIP/2.0/UDP "+other.String()+";rport;branch="+sip.NewBranch())
		out := r.to(r.in(other, "udp", again), icscf1)
		if digestGet(out.Get("Authorization"), "integrity-protected") != "ip-assoc-yes" || !strings.Contains(out.Get("Path"), reg.token) {
			t.Errorf("not seen as a renewal: %s", out.Bytes())
		}
		ok := msgs[10].Clone()
		vias, _ := out.List("Via")
		ok.SetList("Via", vias)
		ok.Set("CSeq", "9 REGISTER")
		r.to(r.in(icscf1, "tcp", ok), other)
		if n, d := r.p.Counts(); n != 1 || d != 1 || r.p.store.source(at(phone)) != reg {
			t.Errorf("%d registrations, %d dialogs", n, d)
		}
		// Another phone's address is still unknown.
		if out := r.in(netip.MustParseAddrPort("198.18.3.51:5060"), "udp", request("INVITE", "198.18.3.51:5060")); len(out) != 0 {
			t.Error("stranger answered")
		}
	})
}

// pcap: testdata/pcaps/volte-nokia-udp-register-tcp-call.pcap frames 1-50:
// sec-agree refused, registration over UDP, then a call over TCP from port 1025.
func TestReplayNokia(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, nil)
		msgs, src, network := load(t, "volte-nokia-udp-register-tcp-call.pcap")
		play := func(frame int) []sent { return r.in(src[frame-1], network[frame-1], msgs[frame-1]) }
		fromCore := func(frame int, req *sip.Message) []sent {
			m := msgs[frame-1].Clone()
			v, _ := req.List("Via")
			m.SetList("Via", v)
			return r.in(src[frame-1], network[frame-1], m)
		}
		nokia := netip.AddrPortFrom(src[2].Addr(), 5060)
		if c := r.to(play(1), nokia).StatusCode; c != 420 {
			t.Fatalf("sec-agree: %d", c)
		}
		first := r.to(play(3), icscf1)
		if c := r.to(fromCore(6, first), nokia).StatusCode; c != 401 {
			t.Fatalf("challenge: %d", c)
		}
		second := r.to(play(8), icscf1)
		if c := r.to(fromCore(11, second), nokia).StatusCode; c != 200 {
			t.Fatalf("register: %d", c)
		}
		inv := msgs[40].Clone()
		if src[40].Port() != 1025 || network[40] != "tcp" {
			t.Fatal("wrong frame", src[40])
		}
		out := r.to(r.in(src[40], network[40], inv), sAddr)
		if out.Method != "INVITE" || out.Count("P-Asserted-Identity") != 1 {
			t.Fatalf("INVITE: %s", out.Bytes())
		}
		if c := r.to(fromCore(45, out), nokia).StatusCode; c != 180 {
			t.Errorf("ringing: %d", c)
		}
	})
}

// at is how a phone that is not behind a NAT is known.
func at(a netip.AddrPort) place { return place{addr: a.Addr()} }
