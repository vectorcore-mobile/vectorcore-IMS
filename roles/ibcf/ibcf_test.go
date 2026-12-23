package ibcf

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"vectorcore-ims/internal/b2bua"
	"vectorcore-ims/internal/config"
	"vectorcore-ims/internal/resolve"
	"vectorcore-ims/internal/rtpengine"
	"vectorcore-ims/internal/sdp"
	"vectorcore-ims/internal/sip"
	"vectorcore-ims/internal/transport"
	"vectorcore-ims/internal/txn"
)

var timers = txn.Timers{T1: 500 * time.Millisecond, T2: 4 * time.Second, T4: 5 * time.Second, D: 33 * time.Second}

var (
	inAddr  = netip.MustParseAddrPort("10.0.0.1:5060")
	outAddr = netip.MustParseAddrPort("10.0.0.2:5060")
)

// network joins the IBCF's two layers and test user agents over "TCP".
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

func (u *ua) send(to netip.AddrPort, s string) {
	u.t.Helper()
	m, err := sip.ParseDatagram([]byte(strings.ReplaceAll(s, "\n", "\r\n")))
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

func (u *ua) expect(what string) *sip.Message {
	u.t.Helper()
	synctest.Wait()
	u.mu.Lock()
	defer u.mu.Unlock()
	for len(u.inbox) > 0 {
		m := u.inbox[0]
		u.inbox = u.inbox[1:]
		if m.StatusCode == 100 {
			continue
		}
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
	u.t.Fatalf("%s: nothing received, want %s", u.name, what)
	return nil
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

func (u *ua) reply(to netip.AddrPort, req *sip.Message, code int, extra, body string) {
	r := sip.NewResponse(req, code, u.name+"tag")
	if code > 100 && code < 300 {
		r.Add("Contact", "<sip:"+u.name+"@"+u.addr.String()+";transport=tcp>")
	}
	for _, line := range strings.Split(extra, "\n") {
		if name, v, ok := strings.Cut(line, ": "); ok {
			r.Add(name, v)
		}
	}
	if body != "" {
		r.Add("Content-Type", "application/sdp")
		r.Body = []byte(body)
	}
	u.sendMsg(to, r)
}

// engine answers like an rtpengine: each description comes back with its
// address.
type engine struct {
	mu       sync.Mutex
	commands []string
	raw      []string // the commands as sent
}

var cmdRE = regexp.MustCompile(`7:command\d+:(offer|answer|delete|ping)`)
var connRE = regexp.MustCompile(`IN IP4 [0-9.]+`) // c= and, as with "replace origin", o=

func (e *engine) Exchange(_ context.Context, _ netip.AddrPort, b []byte) ([]byte, error) {
	s := string(b)
	cmd := cmdRE.FindStringSubmatch(s)[1]
	if cmd == "ping" {
		return []byte("d6:result4:ponge"), nil
	}
	e.mu.Lock()
	e.commands = append(e.commands, cmd)
	e.raw = append(e.raw, s)
	e.mu.Unlock()
	if cmd == "delete" {
		return []byte("d6:result2:oke"), nil
	}
	body := s[strings.Index(s, "v=0"):]
	body = body[:strings.LastIndex(body, "\r\n")+2]
	body = connRE.ReplaceAllString(body, "IN IP4 10.9.9.9")
	return []byte(fmt.Sprintf("d6:result2:ok3:sdp%d:%se", len(body), body)), nil
}

func (e *engine) took() string {
	synctest.Wait()
	e.mu.Lock()
	defer e.mu.Unlock()
	out := strings.Join(e.commands, " ")
	e.commands = nil
	return out
}

// dns knows host names only (no NAPTR or SRV records).
type dns map[string]string

func (d dns) LookupNAPTR(context.Context, string) ([]resolve.NAPTR, error) { return nil, nil }
func (d dns) LookupSRV(context.Context, string, string, string) (string, []*net.SRV, error) {
	return "", nil, &net.DNSError{Err: "no such host", IsNotFound: true}
}
func (d dns) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	if a, ok := d[host]; ok {
		return []netip.Addr{netip.MustParseAddr(a)}, nil
	}
	return nil, &net.DNSError{Err: "no such host", IsNotFound: true}
}

type rig struct {
	t                     *testing.T
	x                     *IBCF
	e                     *b2bua.Engine
	rtp                   *engine
	bgcf, carrier, other  *ua
	icscf1, icscf2, ecscf *ua
}

func settings() Settings {
	return Settings{Inside: inAddr, Outside: outAddr, Host: "ibcf.ims.example",
		Trusted: []netip.Prefix{netip.MustParsePrefix("10.0.0.30/32")},
		ICSCF:   []string{"sip:10.0.0.40:5060;transport=tcp;lr", "sip:10.0.0.41:5060;transport=tcp;lr"},
		ECSCF:   []string{"sip:10.0.0.50:5060;transport=tcp;lr"}, TargetTimeout: 2 * time.Second,
		Peers: []Peer{
			{Name: "carrier", Addresses: []netip.Prefix{netip.MustParsePrefix("10.0.0.20/32")},
				URI: "sip:10.0.0.20:5060;transport=tcp", TelToSIP: true, Remove: []string{"X-Secret"}, SRTP: SRTPPass},
			{Name: "enterprise", Addresses: []netip.Prefix{netip.MustParsePrefix("10.0.0.21/32")},
				URI: "sip:10.0.0.21:5060;transport=tcp", Emergency: true, Trusted: true, SRTP: SRTPPass},
		},
		Media: true, Timers: timers, DNSTimeout: time.Second}
}

func newRig(t *testing.T, set Settings) *rig {
	n := &network{t: t, layers: map[netip.AddrPort]*txn.Layer{}, uas: map[netip.Addr]*ua{}}
	r := &rig{t: t, rtp: &engine{}}
	log := slog.New(slog.DiscardHandler)
	var rc *rtpengine.Client
	if set.Media {
		var err error
		rc, err = rtpengine.New(rtpengine.Config{Servers: []netip.AddrPort{netip.MustParseAddrPort("10.9.9.9:2223")},
			Timeout: time.Second, Retransmit: 100 * time.Millisecond, PingInterval: time.Hour}, r.rtp, log)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		rc.Start(ctx)
	}
	x, err := New(set, dns{"scscf.ims.example": "10.0.0.30"}, rc, log)
	if err != nil {
		t.Fatal(err)
	}
	r.x = x
	r.e = b2bua.New(b2bua.Config{Resolve: x.Resolve}, x, log)
	side := func(name string, a netip.AddrPort) *b2bua.Side {
		s := &b2bua.Side{Name: name, Wire: wire{n, a}, Contact: "sip:" + a.String() + ";transport=tcp", Timers: timers}
		l, err := txn.New(txn.Config{SentBy: a, MaxTransactions: 100, ServerTimers: func(transport.Source) txn.Timers { return timers }},
			wire{n, a}, r.e.Core(s), log)
		if err != nil {
			t.Fatal(err)
		}
		s.Layer = l
		n.layers[a] = l
		return s
	}
	x.Attach(r.e, side("inside", inAddr), side("outside", outAddr))
	mk := func(name, addr string) *ua {
		u := &ua{n: n, t: t, name: name, addr: netip.MustParseAddrPort(addr)}
		n.mu.Lock() // a registration may be sending already
		n.uas[u.addr.Addr()] = u
		n.mu.Unlock()
		return u
	}
	r.bgcf, r.carrier, r.other = mk("bgcf", "10.0.0.30:5060"), mk("carrier", "10.0.0.20:5060"), mk("other", "10.0.0.21:5060")
	r.icscf1, r.icscf2, r.ecscf = mk("icscf1", "10.0.0.40:5060"), mk("icscf2", "10.0.0.41:5060"), mk("ecscf", "10.0.0.50:5060")
	synctest.Wait()
	return r
}

const sdpIn = "v=0\r\no=- 1 1 IN IP4 10.0.0.10\r\ns=-\r\nc=IN IP4 10.0.0.10\r\nt=0 0\r\nm=audio 4000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n"
const sdpOut = "v=0\r\no=- 1 1 IN IP4 10.0.0.20\r\ns=-\r\nc=IN IP4 10.0.0.20\r\nt=0 0\r\nm=audio 6000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n"

func request(method, ruri, via, extra, body string) string {
	s := method + " " + ruri + " SIP/2.0\n" +
		"Via: SIP/2.0/TCP " + via + ";branch=" + sip.NewBranch() + "\n" +
		"Max-Forwards: 60\n" +
		"From: <sip:+15550001@ims.example>;tag=caller1\n" +
		"To: <tel:+15551234>\n" +
		"Call-ID: call1@10.0.0.10\n" +
		"CSeq: 1 " + method + "\n" +
		"Contact: <sip:" + via + ";transport=tcp>\n" + extra
	s = strings.ReplaceAll(s, "\n", "\r\n")
	if body != "" {
		s += "Content-Type: application/sdp\r\n"
	}
	return s + fmt.Sprintf("Content-Length: %d\r\n\r\n", len(body)) + body
}

func send(u *ua, to netip.AddrPort, s string) {
	m, err := sip.ParseDatagram([]byte(s))
	if err != nil {
		u.t.Fatal(err)
	}
	u.sendMsg(to, m)
}

func leaks(t *testing.T, m *sip.Message, words ...string) {
	t.Helper()
	b := string(m.Bytes())
	for _, w := range words {
		if strings.Contains(b, w) {
			t.Errorf("%q crossed:\n%s", w, b)
		}
	}
}

const insideHeaders = "Record-Route: <sip:scscf.ims.example;lr>\n" +
	"P-Asserted-Identity: <sip:+15550001@ims.example>\n" +
	"P-Charging-Vector: icid-value=abc\n" +
	"P-Charging-Function-Addresses: ccf=cdf.ims.example\n" +
	"P-Access-Network-Info: 3GPP-E-UTRAN-FDD; utran-cell-id-3gpp=0010100010019B01\n" +
	"Feature-Caps: *;+g.3gpp.icsi-ref\n" +
	"X-Secret: inside\n"

func TestOutToPeer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, settings())
		defer r.e.Close()
		send(r.bgcf, inAddr, request("INVITE", "tel:+15551234;cpc=ordinary", "10.0.0.30:5060",
			"Route: <sip:ibcf.ims.example;lr>, <sip:10.0.0.20:5060;transport=tcp;lr>\n"+insideHeaders, sdpIn))
		inv := r.carrier.expect("INVITE")
		if inv.RequestURI != "sip:+15551234@10.0.0.20:5060;user=phone" {
			t.Errorf("Request-URI %s", inv.RequestURI)
		}
		leaks(t, inv, "10.0.0.1", "10.0.0.10", "10.0.0.30", "scscf", "call1", "caller1", "P-Charging", "P-Access-Network-Info",
			"Feature-Caps", "X-Secret", "Route:")
		if inv.Get("P-Asserted-Identity") != "<sip:+15550001@ims.example>" || !strings.Contains(string(inv.Body), "c=IN IP4 10.9.9.9") {
			t.Errorf("INVITE to the peer:\n%s", inv.Bytes())
		}
		if got := r.rtp.took(); got != "offer" {
			t.Errorf("rtpengine: %s", got)
		}
		r.carrier.reply(outAddr, inv, 200, "Reason: Q.850;cause=16\nP-Charging-Vector: icid-value=peer", sdpOut)
		ok := r.bgcf.expect("200 INVITE")
		leaks(t, ok, "10.0.0.20", "10.0.0.2", "carriertag", "P-Charging-Vector")
		if !strings.Contains(string(ok.Body), "c=IN IP4 10.9.9.9") || ok.Get("Call-ID") != "call1@10.0.0.10" {
			t.Errorf("200 inside:\n%s", ok.Bytes())
		}
		if got := r.rtp.took(); got != "answer" {
			t.Errorf("rtpengine: %s", got)
		}
		if s := r.x.PeerStats("carrier"); s.Out != 1 || s.Active != 1 {
			t.Errorf("stats %+v", s)
		}
		calls := r.x.Calls()
		if len(calls) != 1 || calls[0].Peer != "carrier" || calls[0].FromPeer {
			t.Fatalf("calls %+v", calls)
		}
		calls[0].Release("operator")
		r.bgcf.expect("BYE")
		r.carrier.expect("BYE")
		if got := r.rtp.took(); got != "delete" {
			t.Errorf("rtpengine: %s", got)
		}
		if s := r.x.PeerStats("carrier"); s.Active != 0 {
			t.Errorf("stats %+v", s)
		}
	})
}

// A response to an untrusted peer loses Reason (§4.4.7) and the inside's
// screening; one from the peer loses its asserted identity (RFC 3325 §5).
func TestInFromPeer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, settings())
		defer r.e.Close()
		send(r.carrier, outAddr, request("INVITE", "sip:+15550001@10.0.0.2", "10.0.0.20:5060",
			"P-Asserted-Identity: <sip:+15551234@carrier.example>\nP-Charging-Vector: icid-value=x\nFeature-Caps: *;+a\n"+
				"Resource-Priority: esnet.0\nX-Secret: peer\n", sdpOut))
		inv := r.icscf1.expect("INVITE")
		if inv.Get("Route") != "<sip:10.0.0.40:5060;transport=tcp;lr>" || inv.RequestURI != "tel:+15550001" {
			t.Errorf("to the I-CSCF:\n%s", inv.Bytes())
		}
		leaks(t, inv, "10.0.0.20", "P-Asserted-Identity", "P-Charging-Vector", "Feature-Caps", "Resource-Priority", "X-Secret", "call1")
		// The first I-CSCF is silent: the second gets it.
		time.Sleep(2*time.Second + time.Millisecond)
		inv2 := r.icscf2.expect("INVITE")
		if inv2.Get("Route") != "<sip:10.0.0.41:5060;transport=tcp;lr>" {
			t.Errorf("Route %s", inv2.Get("Route"))
		}
		r.icscf2.reply(inAddr, inv2, 486, "Reason: SIP;cause=486\nP-Charging-Vector: icid-value=in", "")
		busy := r.carrier.expect("486 INVITE")
		leaks(t, busy, "Reason", "P-Charging-Vector", "icscf2")
		r.icscf2.expect("ACK")
		if s := r.x.PoolStats(settings().ICSCF[0]); s.Tried != 1 || s.Failed != 1 {
			t.Errorf("pool 1 %+v", s)
		}
		if s := r.x.PoolStats(settings().ICSCF[1]); s.Tried != 1 || s.Rejected != 1 {
			t.Errorf("pool 2 %+v", s)
		}
		if s := r.x.PeerStats("carrier"); s.In != 1 || s.Active != 0 {
			t.Errorf("peer %+v", s)
		}
	})
}

func TestRefused(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, settings())
		defer r.e.Close()
		for _, c := range []struct {
			from *ua
			to   netip.AddrPort
			msg  string
			want string
		}{
			// Not a peer.
			{r.icscf1, outAddr, request("INVITE", "sip:+15550001@10.0.0.2", "10.0.0.40:5060", "", ""), "403 INVITE"},
			// §5.10.3.2 — "orig" from an untrusted peer.
			{r.carrier, outAddr, request("INVITE", "sip:+15550001@10.0.0.2", "10.0.0.20:5060", "Route: <sip:10.0.0.2;lr;orig>\n", ""), "403 INVITE"},
			// An emergency call from a peer not allowed them.
			{r.carrier, outAddr, request("INVITE", "urn:service:sos", "10.0.0.20:5060", "", ""), "403 INVITE"},
			{r.carrier, outAddr, request("REGISTER", "sip:ims.example", "10.0.0.20:5060", "", ""), "403 REGISTER"},
			// subscribe: false (the default).
			{r.carrier, outAddr, request("SUBSCRIBE", "sip:+15550001@10.0.0.2", "10.0.0.20:5060", "Event: presence\n", ""), "403 SUBSCRIBE"},
			// A peer's keep-alive.
			{r.carrier, outAddr, request("OPTIONS", "sip:10.0.0.2:5060", "10.0.0.20:5060", "", ""), "200 OPTIONS"},
			// Inside, not trusted.
			{r.icscf1, inAddr, request("INVITE", "tel:+15551234", "10.0.0.40:5060", "Route: <sip:ibcf.ims.example;lr>, <sip:10.0.0.20:5060;transport=tcp;lr>\n", ""), "403 INVITE"},
			// Inside, no peer named.
			{r.bgcf, inAddr, request("INVITE", "tel:+15551234", "10.0.0.30:5060", "Route: <sip:ibcf.ims.example;lr>, <sip:10.0.0.99;lr>\n", ""), "404 INVITE"},
		} {
			send(c.from, c.to, c.msg)
			c.from.expect(c.want)
		}
		r.icscf1.none()
		r.carrier.none()
		if s := r.x.PeerStats("carrier"); s.Refused != 3 || !strings.Contains(s.LastRefusal, "SUBSCRIBE") {
			t.Errorf("peer %+v", s)
		}
	})
}

func TestEmergencyFromPeer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, settings())
		defer r.e.Close()
		send(r.other, outAddr, request("INVITE", "urn:service:sos.police", "10.0.0.21:5060", "P-Asserted-Identity: <sip:+15559999@pbx.example>\n", sdpOut))
		inv := r.ecscf.expect("INVITE")
		if inv.Get("Route") != "<sip:10.0.0.50:5060;transport=tcp;lr>" || inv.RequestURI != "urn:service:sos.police" {
			t.Errorf("to the E-CSCF:\n%s", inv.Bytes())
		}
		// A trusted peer keeps its asserted identity.
		if inv.Get("P-Asserted-Identity") != "<sip:+15559999@pbx.example>" {
			t.Error("asserted identity of a trusted peer removed")
		}
		r.icscf1.none()
	})
}

// §5.10.8 — "id" and "user" privacy toward an untrusted peer.
func TestPrivacy(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, settings())
		defer r.e.Close()
		send(r.bgcf, inAddr, request("INVITE", "tel:+15551234", "10.0.0.30:5060",
			"Route: <sip:ibcf.ims.example;lr>, <sip:10.0.0.20:5060;transport=tcp;lr>\nPrivacy: id; user\n"+insideHeaders, sdpIn))
		inv := r.carrier.expect("INVITE")
		leaks(t, inv, "P-Asserted-Identity", "+15550001")
		if from, _ := sip.ParseNameAddr(inv.Get("From")); from.URI != "sip:anonymous@anonymous.invalid" || from.Tag() == "" {
			t.Errorf("From %s", inv.Get("From"))
		}
		if inv.Get("Privacy") != "id; user" {
			t.Errorf("Privacy %q", inv.Get("Privacy")) // §4.4.2: "id" stays
		}
		// The B leg's dialog still works with the anonymous From.
		r.carrier.reply(outAddr, inv, 200, "", sdpOut)
		ok := r.bgcf.expect("200 INVITE")
		ack := strings.Replace(request("ACK", "sip:10.0.0.1:5060;transport=tcp", "10.0.0.30:5060", "", ""), "To: <tel:+15551234>",
			"To: "+ok.Get("To"), 1)
		send(r.bgcf, inAddr, ack)
		r.carrier.expect("ACK")
	})
}

func TestWithoutMedia(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		set := settings()
		set.Media = false
		r := newRig(t, set)
		defer r.e.Close()
		send(r.bgcf, inAddr, request("INVITE", "tel:+15551234", "10.0.0.30:5060",
			"Route: <sip:ibcf.ims.example;lr>, <sip:10.0.0.20:5060;transport=tcp;lr>\n", sdpIn))
		inv := r.carrier.expect("INVITE")
		if string(inv.Body) != sdpIn {
			t.Error("description changed without rtpengine")
		}
	})
}

func TestScreenParams(t *testing.T) {
	for in, want := range map[string]string{
		"tel:+15551234;cpc=ordinary;oli=00":            "tel:+15551234",
		"sip:+15551234;cpc=x;npdi@h;user=phone;iotl=x": "sip:+15551234;npdi@h;user=phone",
		"sip:h;lr":        "sip:h;lr",
		"urn:service:sos": "urn:service:sos",
	} {
		if got := withoutParams(in); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
	if got := telToSIP("tel:+15551234;npdi", "sip:[2001:db8::1]:5070;transport=tcp"); got != "sip:+15551234;npdi@[2001:db8::1]:5070;user=phone" {
		t.Errorf("telToSIP: %s", got)
	}
}

func TestSettingsValidate(t *testing.T) {
	for name, change := range map[string]func(*Settings){
		"same address":       func(s *Settings) { s.Outside = s.Inside },
		"no I-CSCF":          func(s *Settings) { s.ICSCF = nil },
		"I-CSCF without lr":  func(s *Settings) { s.ICSCF = []string{"sip:10.0.0.40"} },
		"emergency, no pool": func(s *Settings) { s.ECSCF = nil },
		"peer without name":  func(s *Settings) { s.Peers[0].Name = "" },
		"two peers one name": func(s *Settings) { s.Peers[1].Name = "carrier" },
		"peer URI with user": func(s *Settings) { s.Peers[0].URI = "sip:a@10.0.0.20" },
		"remove our header":  func(s *Settings) { s.Peers[0].Remove = []string{"Via"} },
		"codecs, no media":   func(s *Settings) { s.Media = false; s.Peers[0].Codecs = []string{"PCMU"} },
		"auth, no password":  func(s *Settings) { s.Peers[0].Auth = &Credentials{User: "u"} },
		"no srtp mode":       func(s *Settings) { s.Peers[0].SRTP = "" },
		"srtp, no media":     func(s *Settings) { s.Media = false; s.Peers[0].SRTP = SRTPTerminate },
		"timeout too long":   func(s *Settings) { s.TargetTimeout = 64 * s.Timers.T1 },
	} {
		s := settings()
		change(&s)
		if s.Validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := settings().Validate(); err != nil {
		t.Error(err)
	}
}

// Which description is an offer and which an answer (RFC 3261 §13.2.1):
// a late offer in the 200 is answered in the ACK; a re-INVITE from the peer
// is a new offer.
func TestOfferAnswer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, settings())
		defer r.e.Close()
		send(r.bgcf, inAddr, request("INVITE", "tel:+15551234", "10.0.0.30:5060",
			"Route: <sip:ibcf.ims.example;lr>, <sip:10.0.0.20:5060;transport=tcp;lr>\n", ""))
		inv := r.carrier.expect("INVITE")
		r.carrier.reply(outAddr, inv, 200, "", sdpOut)
		ok := r.bgcf.expect("200 INVITE")
		if got := r.rtp.took(); got != "offer" {
			t.Errorf("200 with the late offer: %s", got)
		}
		ack := strings.Replace(request("ACK", "sip:10.0.0.1:5060;transport=tcp", "10.0.0.30:5060", "", sdpIn),
			"To: <tel:+15551234>", "To: "+ok.Get("To"), 1)
		send(r.bgcf, inAddr, ack)
		if a := r.carrier.expect("ACK"); !strings.Contains(string(a.Body), "10.9.9.9") {
			t.Errorf("ACK:\n%s", a.Bytes())
		}
		if got := r.rtp.took(); got != "answer" {
			t.Errorf("ACK with the answer: %s", got)
		}
		// The peer sends a re-INVITE with a new offer.
		re := "INVITE sip:10.0.0.2:5060;transport=tcp SIP/2.0\r\n" +
			"Via: SIP/2.0/TCP 10.0.0.20:5060;branch=" + sip.NewBranch() + "\r\nMax-Forwards: 70\r\n" +
			"From: " + inv.Get("To") + ";tag=carriertag\r\nTo: " + inv.Get("From") + "\r\n" +
			"Call-ID: " + inv.Get("Call-ID") + "\r\nCSeq: 1 INVITE\r\nContact: <sip:carrier@10.0.0.20:5060;transport=tcp>\r\n" +
			"Content-Type: application/sdp\r\n" + fmt.Sprintf("Content-Length: %d\r\n\r\n", len(sdpOut)) + sdpOut
		send(r.carrier, outAddr, re)
		reIn := r.bgcf.expect("INVITE")
		if got := r.rtp.took(); got != "offer" {
			t.Errorf("re-INVITE: %s", got)
		}
		r.bgcf.reply(inAddr, reIn, 200, "", sdpIn)
		r.carrier.expect("200 INVITE")
		if got := r.rtp.took(); got != "answer" {
			t.Errorf("200 to the re-INVITE: %s", got)
		}
	})
}

// The SRTP options for each mode, direction and offer (media.go).
func TestCrypto(t *testing.T) {
	plain := []sdp.Media{{Port: 4000, Proto: "RTP/AVP"}}
	fb := []sdp.Media{{Port: 4000, Proto: "RTP/AVPF"}}
	srtp := []sdp.Media{{Port: 4000, Proto: "RTP/SAVP", Lines: []string{"a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:x"}}}
	null := []sdp.Media{{Port: 4000, Proto: "RTP/SAVP", Lines: []string{"a=crypto:1 NULL_HMAC_SHA1_80 inline:x"}}}
	tls := []sdp.Media{{Port: 4000, Proto: "UDP/TLS/RTP/SAVP"}}
	for _, c := range []struct {
		mode           SRTPMode
		list           []sdp.Media
		answer, toPeer bool
		want           string // rtpengine.Crypto, or the error
	}{
		{SRTPPass, plain, false, true, "{Protocol: SDESOnly:true NoNewSuites:true NoSDES:false NoSuites:[] OSRTP:[]}"},
		{SRTPPass, srtp, false, false, "{Protocol: SDESOnly:true NoNewSuites:true NoSDES:false NoSuites:[] OSRTP:[]}"},
		{SRTPPass, plain, true, true, "{Protocol: SDESOnly:true NoNewSuites:false NoSDES:false NoSuites:[] OSRTP:[]}"},
		{SRTPTerminate, plain, false, true, "{Protocol:RTP/SAVP SDESOnly:true NoNewSuites:false NoSDES:false NoSuites:[NULL_HMAC_SHA1_80 NULL_HMAC_SHA1_32] OSRTP:[]}"},
		{SRTPTerminate, fb, false, true, "{Protocol:RTP/SAVPF SDESOnly:true NoNewSuites:false NoSDES:false NoSuites:[NULL_HMAC_SHA1_80 NULL_HMAC_SHA1_32] OSRTP:[]}"},
		{SRTPTerminate, srtp, false, false, "{Protocol:RTP/AVP SDESOnly:true NoNewSuites:false NoSDES:false NoSuites:[NULL_HMAC_SHA1_80 NULL_HMAC_SHA1_32] OSRTP:[]}"},
		{SRTPTerminate, plain, false, false, errPlain.Error()},
		{SRTPTerminate, plain, true, false, "{Protocol: SDESOnly:true NoNewSuites:false NoSDES:false NoSuites:[NULL_HMAC_SHA1_80 NULL_HMAC_SHA1_32] OSRTP:[]}"},
		{SRTPOpportune, plain, false, true, "{Protocol: SDESOnly:true NoNewSuites:false NoSDES:false NoSuites:[NULL_HMAC_SHA1_80 NULL_HMAC_SHA1_32] OSRTP:[offer]}"},
		{SRTPOpportune, srtp, false, true, "{Protocol: SDESOnly:true NoNewSuites:true NoSDES:false NoSuites:[NULL_HMAC_SHA1_80 NULL_HMAC_SHA1_32] OSRTP:[]}"},
		{SRTPOpportune, srtp, false, false, "{Protocol:RTP/AVP SDESOnly:true NoNewSuites:false NoSDES:false NoSuites:[NULL_HMAC_SHA1_80 NULL_HMAC_SHA1_32] OSRTP:[]}"},
		{SRTPOpportune, plain, false, false, "{Protocol: SDESOnly:true NoNewSuites:false NoSDES:true NoSuites:[NULL_HMAC_SHA1_80 NULL_HMAC_SHA1_32] OSRTP:[]}"},
		{SRTPOpportune, plain, true, true, "{Protocol: SDESOnly:true NoNewSuites:false NoSDES:false NoSuites:[NULL_HMAC_SHA1_80 NULL_HMAC_SHA1_32] OSRTP:[accept]}"},
		{SRTPOpportune, plain, true, false, "{Protocol: SDESOnly:true NoNewSuites:false NoSDES:false NoSuites:[NULL_HMAC_SHA1_80 NULL_HMAC_SHA1_32] OSRTP:[]}"},
		{SRTPPass, tls, false, true, errDTLS.Error()},
		{SRTPTerminate, null, false, false, errPlain.Error()},
	} {
		md := &media{srtp: c.mode}
		got, err := md.crypto(c.list, c.answer, c.toPeer)
		s := fmt.Sprintf("%+v", got)
		if err != nil {
			s = err.Error()
		}
		if s != c.want {
			t.Errorf("%s %s answer=%t toPeer=%t: %s, want %s", c.mode, c.list[0].Proto, c.answer, c.toPeer, s, c.want)
		}
	}
}

// A terminate peer: our plain offer goes to it as SRTP; its plain offer gets 488.
func TestSRTPTerminate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		set := settings()
		set.Peers[0].SRTP = SRTPTerminate
		r := newRig(t, set)
		defer r.e.Close()
		send(r.bgcf, inAddr, request("INVITE", "tel:+15551234", "10.0.0.30:5060",
			"Route: <sip:ibcf.ims.example;lr>, <sip:10.0.0.20:5060;transport=tcp;lr>\n", sdpIn))
		r.carrier.expect("INVITE")
		r.rtp.mu.Lock()
		offer := r.rtp.raw[len(r.rtp.raw)-1]
		r.rtp.mu.Unlock()
		if !strings.Contains(offer, "18:transport-protocol8:RTP/SAVP") || !strings.Contains(offer, "4:DTLS3:off") {
			t.Errorf("offer toward the peer: %s", offer)
		}
		send(r.carrier, outAddr, request("INVITE", "sip:+15550001@10.0.0.2", "10.0.0.20:5060", "", sdpOut))
		r.carrier.expect("488 INVITE")
		r.icscf1.none()
	})
}

func TestLoadExample(t *testing.T) {
	if err := config.CheckPaths(&Config{}, RestartPaths); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"../../config/ibcf.example.yaml", os.Getenv("LABCFG")} {
		if p == "" {
			continue
		}
		var c Config
		if err := config.Load(p, &c); err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		if p != os.Getenv("LABCFG") {
			s, _ := c.Settings()
			if len(s.Peers) != 1 || s.Peers[0].Trusted || !s.Peers[0].TelToSIP || len(s.ICSCF) != 1 || !s.Media {
				t.Errorf("%+v", s)
			}
		}
	}
}

// FuzzScreen: the border screening of any message, both ways, and the
// tel-to-SIP mapping, never fail.
func FuzzScreen(f *testing.F) {
	f.Add([]byte(request("INVITE", "tel:+15551234;cpc=x", "10.0.0.30:5060", "Privacy: id;user\n"+insideHeaders, sdpIn)))
	f.Add([]byte("SIP/2.0 200 OK\r\nVia: SIP/2.0/UDP h\r\nFrom: <sip:a@b;iotl=x>;tag=1\r\nTo: x\r\nReason: q\r\n\r\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		m, err := sip.ParseDatagram(b)
		if err != nil {
			return
		}
		screenOut(m.Clone())
		screenIn(m.Clone(), false)
		c := m.Clone()
		screenIn(c, true)
		fromAsIdentity(c, 11)
		if m.IsRequest() {
			_ = telToSIP(m.RequestURI, "sip:[2001:db8::1]:5070")
		}
	})
}

// inCall is a request of the carrier's call (request's Call-ID and tag)
// after the 200 with To tag tag.
func inCall(method string, cseq int, tag, extra string) string {
	s := request(method, "sip:10.0.0.2:5060;transport=tcp", "10.0.0.20:5060", extra, "")
	s = strings.Replace(s, "To: <tel:+15551234>\r\n", "To: <tel:+15551234>;tag="+tag+"\r\n", 1)
	return strings.Replace(s, "CSeq: 1 "+method, fmt.Sprintf("CSeq: %d %s", cseq, method), 1)
}

// TestReferInCall: a REFER from the peer inside a call is refused unless
// the peer has refer: true (operator decision 2026-12-13); allowed, it
// crosses with its Refer-To as sent and its NOTIFY comes back.
func TestReferInCall(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		set := settings()
		set.Media = false
		r := newRig(t, set)
		defer r.e.Close()
		send(r.carrier, outAddr, request("INVITE", "sip:+15550001@10.0.0.2", "10.0.0.20:5060", "", ""))
		inv := r.icscf1.expect("INVITE")
		r.icscf1.reply(inAddr, inv, 200, "", "")
		tag := tagOf(r.carrier.expect("200 INVITE").Get("To"))
		send(r.carrier, outAddr, inCall("ACK", 1, tag, ""))
		r.icscf1.expect("ACK")
		referTo := "Refer-To: <sip:+15550002@carrier.example;user=phone>\n"
		send(r.carrier, outAddr, inCall("REFER", 2, tag, referTo))
		r.carrier.expect("403 REFER")
		r.icscf1.none()

		set.Peers[0].Refer = true
		if err := r.x.Apply(set); err != nil {
			t.Fatal(err)
		}
		send(r.carrier, outAddr, inCall("REFER", 3, tag, referTo))
		ref := r.icscf1.expect("REFER")
		if ref.Get("Refer-To") != "<sip:+15550002@carrier.example;user=phone>" || ref.Get("Contact") != "<sip:10.0.0.1:5060;transport=tcp>" {
			t.Errorf("REFER inside:\n%s", ref.Bytes())
		}
		leaks(t, ref, "10.0.0.20", "caller1", "call1")
		r.icscf1.reply(inAddr, ref, 202, "", "")
		r.carrier.expect("202 REFER")
		if calls := r.x.Calls(); len(calls) != 1 {
			t.Errorf("calls %+v", calls)
		}
	})
}

// TestRegisterWithPeer: a peer we register with (operator decision
// 2026-12-13): calls to it get 503 until a binding is in place; calls it
// sends to our registered Contact take the called party from To; the
// binding is removed at the end (RFC 3261 §10.2.2).
func TestRegisterWithPeer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		set := settings()
		set.Media = false
		set.Peers[0].Auth = &Credentials{User: "trunk1", Password: "secret"}
		set.Peers[0].Register = true
		set.Peers[0].Registration = &Registration{Registrar: "sip:10.0.0.20:5060;transport=tcp", AOR: "sip:trunk1@carrier.example",
			Expires: time.Hour, RefreshBefore: time.Minute, Retry: 30 * time.Second, RetryMax: 10 * time.Minute}
		r := newRig(t, set)
		defer r.e.Close()
		reg := r.carrier.expect("REGISTER")
		if reg.RequestURI != "sip:10.0.0.20:5060;transport=tcp" || reg.Get("Contact") != "<sip:trunk1@10.0.0.2:5060;transport=tcp>" ||
			reg.Get("To") != "<sip:trunk1@carrier.example>" {
			t.Errorf("REGISTER:\n%s", reg.Bytes())
		}
		out := func() string {
			return request("INVITE", "tel:+15551234", "10.0.0.30:5060", "Route: <sip:ibcf.ims.example;lr>, <sip:10.0.0.20:5060;transport=tcp;lr>\n", "")
		}
		send(r.bgcf, inAddr, out())
		r.bgcf.expect("503 INVITE")
		r.carrier.reply(outAddr, reg, 401, `WWW-Authenticate: Digest realm="carrier.example", nonce="n1"`, "")
		reg2 := r.carrier.expect("REGISTER")
		if !strings.Contains(reg2.Get("Authorization"), `username="trunk1"`) {
			t.Errorf("REGISTER again:\n%s", reg2.Bytes())
		}
		r.carrier.reply(outAddr, reg2, 200, "Expires: 600", "")
		if st, ok := r.x.RegStatus("carrier"); !ok || st.State != "registered" {
			t.Errorf("status %+v", st)
		}
		send(r.bgcf, inAddr, strings.Replace(out(), "Call-ID: call1", "Call-ID: call2", 1))
		inv := r.carrier.expect("INVITE")
		r.carrier.reply(outAddr, inv, 486, "", "")
		r.bgcf.expect("486 INVITE")
		r.carrier.expect("ACK")
		// Its keep-alive to our Contact is answered here.
		send(r.carrier, outAddr, request("OPTIONS", "sip:trunk1@10.0.0.2:5060;transport=tcp", "10.0.0.20:5060", "", ""))
		r.carrier.expect("200 OPTIONS")
		// From the peer, to our Contact: the called party is in To.
		send(r.carrier, outAddr, request("INVITE", "sip:trunk1@10.0.0.2:5060;transport=tcp", "10.0.0.20:5060", "", ""))
		in := r.icscf1.expect("INVITE")
		if in.RequestURI != "tel:+15551234" {
			t.Errorf("Request-URI inside %s", in.RequestURI)
		}
		r.icscf1.reply(inAddr, in, 486, "", "")
		r.carrier.expect("486 INVITE")
		r.icscf1.expect("ACK")
		done := make(chan struct{})
		go func() { r.x.Close(context.Background()); close(done) }()
		un := r.carrier.expect("REGISTER")
		if un.Get("Expires") != "0" {
			t.Errorf("removal:\n%s", un.Bytes())
		}
		r.carrier.reply(outAddr, un, 200, "", "")
		<-done
	})
}

func TestRegisterSettings(t *testing.T) {
	set := settings()
	set.Peers[1].Register = true // trusted
	set.Peers[1].Registration = &Registration{AOR: "sip:carrier.example", Expires: time.Minute, RefreshBefore: time.Hour}
	err := set.Validate()
	for _, want := range []string{"not with trusted", "aor must be", "refresh_before", "retry must"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("want %q in %v", want, err)
		}
	}
	set.Peers[1].Registration = nil
	if err := set.Validate(); err == nil || !strings.Contains(err.Error(), "registration is required") {
		t.Errorf("got %v", err)
	}
}

// A Route entry without a port names the peer whose URI has the default one.
func TestPeerByURIPort(t *testing.T) {
	set := settings()
	x := &IBCF{}
	for route, want := range map[string]string{
		"<sip:10.0.0.20;lr>":                    "carrier",
		"<sip:10.0.0.20:5060;transport=tcp;lr>": "carrier",
		"<sip:10.0.0.20:5070;lr>":               "",
		"<sips:10.0.0.20;lr>":                   "", // another scheme
		"<sip:10.0.0.20;transport=tls;lr>":      "", // 5061
	} {
		got := ""
		if p := x.peerByURI(&set, route); p != nil {
			got = p.Name
		}
		if got != want {
			t.Errorf("%s: %q, want %q", route, got, want)
		}
	}
}

// A number sent to our address enters as a tel URI (entryURI).
func TestEntryURI(t *testing.T) {
	set := settings()
	x := &IBCF{}
	carrier := &set.Peers[0]
	for _, c := range []struct {
		ruri    string
		plus    int
		want    string
		refused bool
	}{
		{ruri: "sip:+15550001@10.0.0.2:5060;user=phone", want: "tel:+15550001"},
		{ruri: "sip:+1-555-0001@10.0.0.2", want: "tel:+15550001"},
		{ruri: "sip:15550001@10.0.0.2", refused: true},
		{ruri: "sip:15550001@10.0.0.2", plus: 8, want: "tel:+15550001"},
		{ruri: "sip:1555000@10.0.0.2", plus: 8, refused: true},
		{ruri: "sip:alice@10.0.0.2", refused: true},
		{ruri: "sip:+15550001@ims.example"}, // not at our address: kept
		{ruri: "tel:+15550001"},
	} {
		carrier.AddPlus = c.plus
		got, why := x.entryURI(&set, carrier, c.ruri)
		if got != c.want || (why != "") != c.refused {
			t.Errorf("%s (%d): %q %q", c.ruri, c.plus, got, why)
		}
	}
}

func TestAddPlusSettings(t *testing.T) {
	set := settings()
	set.Peers[0].AddPlus = 16
	set.Peers[1].AddPlus = 11 // trusted
	err := set.Validate()
	for _, want := range []string{"0 to 15", "for an untrusted peer"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("want %q in %v", want, err)
		}
	}
}

// A BYE is screened like every other request, both ways (TS 24.229 §4.4).
func TestByeScreened(t *testing.T) {
	inCall := func(method, cseq, via, from, to, callID string) string {
		s := request(method, "sip:10.0.0.1:5060", via, insideHeaders, "")
		return strings.NewReplacer("From: <sip:+15550001@ims.example>;tag=caller1", "From: "+from, "To: <tel:+15551234>", "To: "+to,
			"call1@10.0.0.10", callID, "CSeq: 1 ", "CSeq: "+cseq+" ").Replace(s)
	}
	hidden := []string{"P-Charging", "P-Access-Network-Info", "Feature-Caps", "X-Secret"}
	start := func(t *testing.T) (*rig, *sip.Message, *sip.Message) {
		r := newRig(t, settings())
		send(r.bgcf, inAddr, request("INVITE", "tel:+15551234", "10.0.0.30:5060",
			"Route: <sip:ibcf.ims.example;lr>, <sip:10.0.0.20:5060;transport=tcp;lr>\n", sdpIn))
		inv := r.carrier.expect("INVITE")
		r.carrier.reply(outAddr, inv, 200, "", sdpOut)
		ok := r.bgcf.expect("200 INVITE")
		send(r.bgcf, inAddr, inCall("ACK", "1", "10.0.0.30:5060", ok.Get("From"), ok.Get("To"), "call1@10.0.0.10"))
		r.carrier.expect("ACK")
		return r, inv, ok
	}
	synctest.Test(t, func(t *testing.T) {
		r, _, ok := start(t)
		defer r.e.Close()
		send(r.bgcf, inAddr, inCall("BYE", "2", "10.0.0.30:5060", ok.Get("From"), ok.Get("To"), "call1@10.0.0.10"))
		leaks(t, r.carrier.expect("BYE"), hidden...)
	})
	synctest.Test(t, func(t *testing.T) {
		r, inv, _ := start(t)
		defer r.e.Close()
		send(r.carrier, outAddr, inCall("BYE", "2", "10.0.0.20:5060", inv.Get("To")+";tag=carriertag", inv.Get("From"), inv.Get("Call-ID")))
		leaks(t, r.bgcf.expect("BYE"), hidden...)
	})
}
