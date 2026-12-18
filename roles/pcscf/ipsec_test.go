package pcscf

import (
	"encoding/hex"
	"errors"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"vectorcore-ims/internal/proxy"
	"vectorcore-ims/internal/secagree"
	"vectorcore-ims/internal/sip"
	"vectorcore-ims/internal/transport"
	"vectorcore-ims/internal/txn"
	"vectorcore-ims/internal/xfrm"
)

type fakeKernel struct {
	up   map[string]xfrm.TransportSA
	fail bool
}

// id is how Linux names an SA: destination and SPI.
func (k *fakeKernel) id(s xfrm.TransportSA) string {
	return s.Dst.String() + "/" + strconv.Itoa(int(s.SPI))
}
func (k *fakeKernel) Add(l []xfrm.TransportSA) error {
	if k.fail {
		return errors.New("no")
	}
	for _, s := range l {
		if _, dup := k.up[k.id(s)]; dup {
			return errors.New("dup")
		}
		k.up[k.id(s)] = s
	}
	return nil
}
func (k *fakeKernel) Remove(l []xfrm.TransportSA) error {
	for _, s := range l {
		delete(k.up, k.id(s))
	}
	return nil
}

const protPort = 6100

type secRig struct {
	*rig
	k   *fakeKernel
	seq int
}

func secTimers() txn.Timers {
	return txn.Timers{T1: 2 * time.Second, T2: 16 * time.Second, T4: 17 * time.Second, D: 129 * time.Second}
}

func newSecRig(t *testing.T) *secRig {
	r := &secRig{rig: newRig(t, nil), k: &fakeKernel{up: map[string]xfrm.TransportSA{}}}
	s := IPsecSettings{ServerPort: protPort, ClientPorts: []uint16{5100, 5101, 5102}, SPIMin: minSPI, SPIMax: minSPI + 5903, AwaitAuth: 4 * time.Minute, Timers: secTimers(),
		Suites: []secagree.Suite{{Alg: "null", EAlg: "aes-gcm"}, {Alg: "hmac-sha-1-96", EAlg: "aes-cbc"}, {Alg: "hmac-sha-1-96", EAlg: "null"}}}
	if err := r.p.UseIPsec(s, r.k); err != nil {
		t.Fatal(err)
	}
	px, err := proxy.New(proxy.Config{TimerC: 181 * time.Second, Schemes: []string{"sip", "tel"}, Supported: []string{"sec-agree"}}, r.p, r.p.log)
	if err != nil {
		t.Fatal(err)
	}
	if r.l, err = txn.New(txn.Config{SentBy: self, MaxTransactions: 1000, ServerTimers: r.p.ServerTimers, ViaPorts: s.ViaPorts(), ResponseDest: r.p.ResponseDest}, r, r.p, r.p.log); err != nil {
		t.Fatal(err)
	}
	px.Attach(r.l, r)
	r.p.Attach(r.l, px, r)
	return r
}

// n is how many associations the kernel has.
func (r *secRig) n() int {
	synctest.Wait()
	r.p.store.mu.Lock()
	defer r.p.store.mu.Unlock()
	return len(r.k.up)
}

// at delivers a message to one of our ports.
func (r *secRig) at(from netip.AddrPort, local uint16, network string, m *sip.Message) []sent {
	synctest.Wait()
	r.take() // our own SUBSCRIBE and its repeats
	r.p.HandleSIP(transport.Source{Network: network, Remote: from, Local: netip.AddrPortFrom(self.Addr(), local)}, m)
	synctest.Wait()
	return r.take()
}

func client(uc string) string {
	n, _ := strconv.Atoi(uc) // a new pair of SPIs for each port, 1234 and 1235 first
	s := ";spi-c=" + strconv.Itoa(1234+n-7002) + ";spi-s=" + strconv.Itoa(1235+n-7002) + ";port-c=" + uc + ";port-s=7003"
	return "ipsec-3gpp;alg=hmac-md5-96;ealg=null" + s + ",ipsec-3gpp;alg=hmac-sha-1-96;ealg=null" + s + ",ipsec-3gpp;alg=hmac-sha-1-96;ealg=aes-cbc" + s
}

const keyCK, keyIK = "000102030405060708090a0b0c0d0e0f", "101112131415161718191a1b1c1d1e1f"

func (r *secRig) reg(answer bool, extra ...string) *sip.Message {
	r.seq++
	m := registerRequest(append([]string{"Require", "sec-agree", "Proxy-Require", "sec-agree", "P-Access-Network-Info", "3GPP-E-UTRAN-FDD;x=1"}, extra...)...)
	m.Set("Via", "SIP/2.0/UDP 198.18.3.50:7003;rport;branch="+sip.NewBranch())
	m.Set("Contact", "<sip:a@198.18.3.50:7003>")
	m.Set("User-Agent", "Test phone")
	m.Set("CSeq", strconv.Itoa(r.seq)+" REGISTER")
	v := `Digest username="a@x", realm="x", nonce="n", uri="sip:x"`
	if answer {
		v += `, response="abc"`
	}
	m.Set("Authorization", v)
	return m
}

func (r *secRig) challenge(req *sip.Message) *sip.Message {
	return answer(req, 401, "WWW-Authenticate", `Digest realm="x", nonce="n", algorithm=AKAv1-MD5, ck="`+keyCK+`", ik="`+keyIK+`"`)
}

// TS 24.229 §5.2.2.2 2), TS 33.203 §6.1.1 — an S-CSCF offering AKAv2-SHA-256
// and AKAv1-MD5 sends two challenges: the keys are taken out of both, the
// order stays, and the associations are set up.
func TestTwoChallenges(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newSecRig(t)
		fwd := r.to(r.at(phone, 5060, "udp", r.reg(false, "Security-Client", client("7002"))), icscf1)
		ch := r.challenge(fwd)
		v1 := ch.Get("WWW-Authenticate")
		ch.Set("WWW-Authenticate", strings.Replace(v1, "AKAv1-MD5", "AKAv2-SHA-256", 1))
		ch.Add("WWW-Authenticate", v1)
		c := r.to(r.in(icscf1, "udp", ch), phone)
		var algs []string
		for _, h := range c.Headers {
			if strings.EqualFold(h.Name, "WWW-Authenticate") {
				algs = append(algs, digestGet(h.Value, "algorithm"))
			}
		}
		if c.StatusCode != 401 || !slices.Equal(algs, []string{"AKAv2-SHA-256", "AKAv1-MD5"}) {
			t.Fatalf("challenge: %s", c.Bytes())
		}
		if b := string(c.Bytes()); strings.Contains(b, keyCK) || strings.Contains(b, keyIK) || strings.Contains(b, "ck=") || strings.Contains(b, "ik=") {
			t.Errorf("keys sent to the phone: %s", b)
		}
		if c.Get("Security-Server") == "" {
			t.Error("no Security-Server: associations not set up")
		}
	})
}

func (r *secRig) ok(req *sip.Message, secs string) *sip.Message {
	return answer(req, 200, "Contact", "<sip:a@198.18.3.50:7003>;expires="+secs, "Service-Route", "<"+scscf+">", "P-Associated-URI", "<sip:a@"+home+">")
}

// challengeVia sends a REGISTER and returns the 401 and where it went.
func (r *secRig) challengeVia(from netip.AddrPort, local uint16, uc string) (sent, *sip.Message) {
	r.t.Helper()
	fwd := r.to(r.at(from, local, "udp", r.reg(false, "Security-Client", client(uc))), icscf1)
	for _, h := range []string{"Security-Client", "Security-Verify", "Proxy-Require"} {
		if fwd.Count(h) != 0 {
			r.t.Errorf("%s passed on", h)
		}
	}
	if fwd.Get("Require") != "path" {
		r.t.Errorf("Require: %q", fwd.Get("Require"))
	}
	out := r.in(icscf1, "udp", r.challenge(fwd))
	if len(out) != 1 {
		r.t.Fatalf("%d messages", len(out))
	}
	return out[0], fwd
}

func (r *secRig) up(uc string, n uint16) []string {
	r.t.Helper()
	c, fwd := r.challengeVia(phone, 5060, uc)
	if c.m.StatusCode != 401 || digestGet(fwd.Get("Authorization"), "integrity-protected") != "no" || strings.Contains(c.m.Get("WWW-Authenticate"), "ck=") || c.d.From != 0 {
		r.t.Fatalf("challenge: %s %v", c.m.Bytes(), c.d)
	}
	return r.finish(c.m, uc, n)
}

func (r *secRig) finish(c *sip.Message, uc string, n uint16) []string {
	r.t.Helper()
	server, _ := c.List("Security-Server")
	out := r.at(netip.AddrPortFrom(phone.Addr(), n), protPort, "udp", r.reg(true, "Security-Client", client(uc), "Security-Verify", strings.Join(server, ", ")))
	fwd := r.to(out, icscf1)
	if digestGet(fwd.Get("Authorization"), "integrity-protected") != "yes" {
		r.t.Errorf("answer: %s", fwd.Get("Authorization"))
	}
	res := r.in(icscf1, "udp", r.ok(fwd, "3600"))
	var got *sent
	for i := range res {
		if res[i].m.StatusCode == 200 {
			got = &res[i]
		}
	}
	if got == nil || got.d.Addr.Port() != 7003 || got.d.From < 5100 {
		r.t.Fatalf("200 to REGISTER: %v", res)
	}
	return server
}

func (r *secRig) cur() *saSet {
	r.p.store.mu.Lock()
	defer r.p.store.mu.Unlock()
	if x := r.p.store.byAddr[at(phone)]; x != nil {
		return x.cur
	}
	return nil
}

func protReq(method string, extra ...string) *sip.Message {
	m := request(method, "198.18.3.50:7003", extra...)
	return m
}

// TS 24.229 §5.2.2.2, TS 33.203 §7.1, §7.2, Annex I.
func TestIPsecRegister(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newSecRig(t)
		server := r.up("7002", 7002)
		// Not the AES-GCM that only we have, nor the MD5 that only the phone has.
		if len(server) != 2 || !strings.Contains(server[0], "q=0.9;alg=hmac-sha-1-96;ealg=aes-cbc") || !strings.Contains(server[1], "q=0.8;alg=hmac-sha-1-96;ealg=null") {
			t.Errorf("Security-Server: %v", server)
		}
		s := r.cur()
		if s == nil || s.phone.EAlg != "aes-cbc" || r.n() != 4 || r.p.IPsecSets() != 1 {
			t.Fatalf("%+v, %d associations", s, r.n())
		}
		ck, _ := hex.DecodeString(keyCK)
		ik, _ := hex.DecodeString(keyIK)
		want := [][4]uint32{{7002, protPort, s.ours.SPIS, 1}, {protPort, 7002, 1234, 0}, {uint32(s.ours.PortC), 7003, 1235, 0}, {7003, uint32(s.ours.PortC), s.ours.SPIC, 1}}
		for i, a := range s.sas {
			in := uint32(0)
			if a.Inbound {
				in = 1
			}
			if want[i] != [4]uint32{uint32(a.SrcPort), uint32(a.DstPort), a.SPI, in} || string(a.EncKey) != string(ck) || string(a.IntKey) != string(ik)+"\x00\x00\x00\x00" {
				t.Errorf("association %d: %+v", i, a)
			}
		}
		// Calls: only under protection.
		uc := netip.AddrPortFrom(phone.Addr(), 7002)
		inv := func() *sip.Message { return protReq("INVITE", "Route", "<sip:198.18.25.50:6100;lr>, <"+scscf+">") }
		for name, out := range map[string][]sent{"plain port": r.at(phone, 5060, "udp", inv()), "other phone port": r.at(netip.AddrPortFrom(phone.Addr(), 7009), protPort, "udp", inv()),
			"stranger": r.at(netip.MustParseAddrPort("198.18.3.99:7002"), protPort, "udp", inv()), "stranger REGISTER": r.at(netip.MustParseAddrPort("198.18.3.99:7002"), protPort, "udp", r.reg(true))} {
			if len(out) != 0 {
				t.Errorf("%s: answered", name)
			}
		}
		bad := inv()
		bad.Add("Security-Verify", server[1])
		out := r.at(uc, protPort, "udp", bad)
		if m := r.to(out, netip.AddrPortFrom(phone.Addr(), 7003)); m.StatusCode != 494 || m.Count("Security-Server") == 0 {
			t.Errorf("changed Security-Verify: %s", m.Bytes())
		}
		good := inv()
		good.Add("Security-Verify", strings.Join(server, ","))
		good.Add("Proxy-Require", "sec-agree")
		good.Add("Require", "sec-agree")
		f := r.to(r.at(uc, protPort, "udp", good), sAddr)
		if f.Count("Security-Verify")+f.Count("Proxy-Require")+f.Count("Require") != 0 || !strings.Contains(f.Get("Record-Route"), "198.18.25.50:5060") {
			t.Errorf("forwarded: %s", f.Bytes())
		}
		res := r.in(sAddr, "udp", answer(f, 200, "Contact", "<sip:x@198.18.25.105>"))
		if len(res) != 1 || res[0].d.From != s.ours.PortC || res[0].d.Addr.Port() != 7003 || !strings.Contains(res[0].m.Get("Record-Route"), "198.18.25.50:6100") {
			t.Fatalf("200 to the phone: %v", res)
		}
		// A request to the phone.
		in := request("INVITE", sAddr.String(), "Route", r.path())
		res = r.in(sAddr, "udp", in)
		for _, x := range res {
			if x.m.Method != "INVITE" {
				continue
			}
			v, _ := x.m.TopVia()
			if x.d.From != s.ours.PortC || x.d.Addr.Port() != 7003 || v.Port != protPort || !strings.Contains(x.m.Get("Record-Route"), "198.18.25.50:6100") {
				t.Errorf("to the phone: %v %s", x.d, x.m.Bytes())
			}
			ring := answer(x.m, 180, "Contact", "<sip:a@198.18.3.50:7003>")
			if len(r.at(phone, 5060, "udp", ring.Clone())) != 0 {
				t.Error("unprotected answer accepted")
			}
			if m := r.to(r.at(uc, protPort, "udp", ring), sAddr); m.StatusCode != 180 || !strings.Contains(m.Get("Record-Route"), "198.18.25.50:5060") {
				t.Errorf("ringing: %s", m.Bytes())
			}
		}
		if l := r.p.Phones(); len(l) != 1 || !l[0].IPsec || l[0].Encryption != "aes-cbc" || l[0].Integrity != "hmac-sha-1-96" || l[0].PhoneClientPort != 7002 || l[0].Number != "a" || l[0].Model != "Test phone" {
			t.Errorf("%+v", l)
		}
		r.p.Close()
		if r.n() != 0 || r.p.IPsecSets() != 0 || len(r.p.sec.spis) != 0 {
			t.Errorf("left behind: %d associations, %d SPIs", r.n(), len(r.p.sec.spis))
		}
	})
}

// TS 33.203 §7.4, §7.4.2a; TS 24.229 §5.2.2.2.
func TestIPsecRenewal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newSecRig(t)
		r.up("7002", 7002)
		old := r.cur()
		uc, uc2 := netip.AddrPortFrom(phone.Addr(), 7002), netip.AddrPortFrom(phone.Addr(), 7004)
		// Renewal without a new challenge keeps the set and makes it last longer.
		time.Sleep(50 * time.Minute)
		f := r.to(r.at(uc, protPort, "udp", r.reg(true, "Security-Client", client("7004"))), icscf1)
		if digestGet(f.Get("Authorization"), "integrity-protected") != "yes" {
			t.Error(f.Get("Authorization"))
		}
		r.in(icscf1, "udp", r.ok(f, "3600"))
		time.Sleep(55 * time.Minute)
		if r.cur() != old || r.n() != 4 {
			t.Fatal("set lost although renewed")
		}
		// Renewal with a challenge, sent under the old set.
		c, _ := r.challengeVia(uc, protPort, "7004")
		if c.d.From != old.ours.PortC || r.n() != 8 {
			t.Fatalf("challenge %v, %d associations", c.d, r.n())
		}
		// The temporary set is for the REGISTER only.
		if len(r.at(uc2, protPort, "udp", protReq("INVITE", "Route", "<"+scscf+">"))) != 0 {
			t.Error("call on a temporary set")
		}
		r.finish(c.m, "7004", 7004)
		if r.cur() != old {
			t.Error("new set used before the phone used it")
		}
		r.to(r.at(uc2, protPort, "udp", protReq("MESSAGE", "Route", "<"+scscf+">")), sAddr)
		next := r.cur()
		if next == old || next.ours.PortC == old.ours.PortC || next.ours.PortS != old.ours.PortS || r.n() != 8 {
			t.Fatalf("after use: %+v", next)
		}
		time.Sleep(64*2*time.Second + time.Second)
		if r.cur() != next || r.n() != 4 {
			t.Errorf("old set still there: %d", r.n())
		}
		// The phone lost everything and starts again, on a new port.
		c, _ = r.challengeVia(phone, 5060, "7006")
		r.finish(c.m, "7006", 7006)
		if r.n() != 4 || r.cur() == next {
			t.Errorf("after a fresh start: %d", r.n())
		}
		// Sign off.
		f = r.to(r.at(netip.AddrPortFrom(phone.Addr(), 7006), protPort, "udp", r.reg(true, "Security-Client", client("7008"))), icscf1)
		r.in(icscf1, "udp", r.ok(f, "0"))
		time.Sleep(100 * time.Second)
		if r.n() != 4 {
			t.Error("removed before the answer could be repeated")
		}
		time.Sleep(30 * time.Second)
		if r.n() != 0 || len(r.p.sec.spis) != 0 {
			t.Errorf("after sign-off: %d", r.n())
		}
	})
}

// A new set that is never used takes over when the old one runs out.
func TestIPsecOldSetExpires(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newSecRig(t)
		r.up("7002", 7002)
		old := r.cur()
		c, _ := r.challengeVia(netip.AddrPortFrom(phone.Addr(), 7002), protPort, "7004")
		r.finish(c.m, "7004", 7004)
		r.p.store.mu.Lock()
		r.p.lifetime(old, time.Second)
		r.p.store.mu.Unlock()
		time.Sleep(2 * time.Second)
		if s := r.cur(); s == nil || s == old || r.n() != 4 {
			t.Errorf("%+v %d", s, r.n())
		}
	})
}

func TestIPsecRefused(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newSecRig(t)
		code := func(name string, out []sent, want int) {
			t.Helper()
			for _, x := range out {
				if x.m.StatusCode > 100 {
					if x.m.StatusCode != want {
						t.Errorf("%s: %d, want %d", name, x.m.StatusCode, want)
					}
					return
				}
			}
			t.Errorf("%s: no answer (%d)", name, len(out))
		}
		first := func(sc string) []sent { return r.at(phone, 5060, "udp", r.reg(false, "Security-Client", sc)) }
		code("only MD5", first("ipsec-3gpp;alg=hmac-md5-96;spi-c=1234;spi-s=1235;port-c=7002;port-s=7003"), 420)
		code("no SPI", first("ipsec-3gpp;alg=hmac-sha-1-96;spi-c=1234;port-c=7002;port-s=7003"), 400)
		code("no Security-Client", r.at(phone, 5060, "udp", r.reg(false)), 400)
		// Keys missing: the phone must not get the 401.
		f := r.to(first(client("7002")), icscf1)
		code("no keys", r.in(icscf1, "udp", answer(f, 401, "WWW-Authenticate", `Digest realm="x", nonce="n"`)), 500)
		r.k.fail = true
		c, _ := r.challengeVia(phone, 5060, "7002")
		if c.m.StatusCode != 500 || strings.Contains(string(c.m.Bytes()), keyCK) || len(r.p.sec.spis) != 0 {
			t.Errorf("kernel failure: %s, %d SPIs", c.m.Bytes(), len(r.p.sec.spis))
		}
		r.k.fail = false
		// Two challenges: the second replaces the first.
		r.challengeVia(phone, 5060, "7002")
		c, _ = r.challengeVia(phone, 5060, "7002")
		if r.n() != 4 {
			t.Errorf("%d associations after two challenges", r.n())
		}
		list, _ := c.m.List("Security-Server")
		sv := strings.Join(list, ",")
		uc := netip.AddrPortFrom(phone.Addr(), 7002)
		code("no Verify", r.at(uc, protPort, "udp", r.reg(true, "Security-Client", client("7002"))), 400)
		code("Verify changed", r.at(uc, protPort, "udp", r.reg(true, "Security-Client", client("7002"), "Security-Verify", strings.Replace(sv, "q=0.9", "q=0.1", 1))), 494)
		code("Client changed", r.at(uc, protPort, "udp", r.reg(true, "Security-Client", client("7005"), "Security-Verify", sv)), 494)
		other := r.reg(true, "Security-Client", client("7002"), "Security-Verify", sv)
		other.Set("Authorization", strings.Replace(other.Get("Authorization"), "a@x", "b@x", 1))
		code("another user", r.at(uc, protPort, "udp", other), 403)
		via := r.reg(true, "Security-Client", client("7002"), "Security-Verify", sv)
		via.Set("Via", "SIP/2.0/UDP 198.18.3.77:7003;branch="+sip.NewBranch())
		code("Via of someone else", r.at(uc, protPort, "udp", via), 400)
		// The network refuses the answer: the set ends soon.
		f = r.to(r.at(uc, protPort, "udp", r.reg(true, "Security-Client", client("7002"), "Security-Verify", sv)), icscf1)
		out := r.in(icscf1, "udp", answer(f, 403))
		if len(out) != 1 || out[0].d.From == 0 {
			t.Errorf("failure not protected: %v", out)
		}
		time.Sleep(129 * time.Second)
		if r.n() != 0 {
			t.Errorf("failed set left: %d", r.n())
		}
		// Never answered: gone after reg-await-auth.
		r.challengeVia(phone, 5060, "7002")
		time.Sleep(4*time.Minute + time.Second)
		if r.n() != 0 || len(r.p.sec.spis) != 0 || len(r.p.sec.pending) != 0 {
			t.Error("unanswered set left")
		}
		// Port in use by a registered phone.
		r.up("7002", 7002)
		code("port in use", first(client("7002")), 403)
		code("SPI in use", first(strings.Replace(client("7002"), "port-c=7002", "port-c=7050", -1)), 403)
		code("server port changed", r.at(uc, protPort, "udp", r.reg(true, "Security-Client", strings.ReplaceAll(client("7004"), "7003", "7013"))), 400)
	})
}

// Phones that do not ask for IPsec register without it.
func TestIPsecOptional(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newSecRig(t)
		r.rig.register()
		if r.n() != 0 || r.cur() != nil {
			t.Error("associations without sec-agree")
		}
		if l := r.p.Phones(); len(l) != 1 || l[0].IPsec || l[0].Encryption != "" {
			t.Errorf("%+v", l)
		}
		msgs, _, _ := load(t, "volte-iphone-mo-remote-bye.pcap")
		if f := r.to(r.in(phone, "tcp", msgs[19]), sAddr); f.Method != "INVITE" {
			t.Error("call not forwarded")
		}
	})
}

// A phone with IPsec that renews without it: the old registration proves nothing.
func TestIPsecDowngrade(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newSecRig(t)
		r.up("7002", 7002)
		m := r.reg(false)
		for _, h := range []string{"Require", "Proxy-Require"} {
			m.Del(h)
		}
		f := r.to(r.at(phone, 5060, "udp", m), icscf1)
		if v := digestGet(f.Get("Authorization"), "integrity-protected"); v != "" {
			t.Errorf("integrity-protected=%q", v)
		}
		if r.n() != 4 {
			t.Error("removed by an unproven request")
		}
		r.in(icscf1, "udp", r.ok(f, "3600"))
		if r.n() != 0 || r.cur() != nil {
			t.Errorf("old set still used: %d", r.n())
		}
	})
}

// A phone starts again over TCP with the port and SPIs it had before. Over UDP
// this is refused (TestIPsecRefused).
func TestIPsecRestart(t *testing.T) {
	for _, user := range []string{"a@x", "b@x"} { // the same phone, or the next one at that address
		synctest.Test(t, func(t *testing.T) {
			r := newSecRig(t)
			r.up("7002", 7002)
			old := r.cur()
			as := func(m *sip.Message) *sip.Message {
				m.Set("Authorization", strings.Replace(m.Get("Authorization"), "a@x", user, 1))
				return m
			}
			tcp := netip.AddrPortFrom(phone.Addr(), 1024)
			// Asking alone changes nothing, whatever goes wrong in the core.
			for _, c := range []int{403, 500, 504} {
				f := r.to(r.at(tcp, 5060, "tcp", as(r.reg(false, "Security-Client", client("7002")))), icscf1)
				r.in(icscf1, "udp", answer(f, c))
				if r.cur() != old || r.n() != 4 {
					t.Fatalf("lost after %d", c)
				}
			}
			f := r.to(r.at(tcp, 5060, "tcp", as(r.reg(false, "Security-Client", client("7002")))), icscf1)
			out := r.in(icscf1, "udp", r.challenge(f))
			var c *sip.Message
			for _, x := range out {
				if x.m.StatusCode == 401 {
					c = x.m
				}
			}
			if c == nil || r.n() != 4 || r.cur() != nil {
				t.Fatalf("challenge: %v, %d associations", out, r.n())
			}
			// Nothing is accepted in the clear meanwhile.
			if len(r.at(phone, 5060, "udp", protReq("INVITE", "Route", "<"+scscf+">"))) != 0 {
				t.Error("call accepted before authentication")
			}
			list, _ := c.List("Security-Server")
			f = r.to(r.at(netip.AddrPortFrom(phone.Addr(), 7002), protPort, "udp", as(r.reg(true, "Security-Client", client("7002"), "Security-Verify", strings.Join(list, ",")))), icscf1)
			r.in(icscf1, "udp", r.ok(f, "3600"))
			if s := r.cur(); s == nil || s == old || s.privateID != user || r.n() != 4 {
				t.Errorf("not registered again: %+v, %d", s, r.n())
			}
			r.p.Close()
			if r.n() != 0 || len(r.p.sec.spis) != 0 {
				t.Error("left behind")
			}
		})
	}
}

// A forged REGISTER that fails in the core must not end a protected registration.
func TestIPsecForgedRegister(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newSecRig(t)
		r.up("7002", 7002)
		f := r.to(r.at(phone, 5060, "udp", r.reg(false, "Security-Client", client("7020"))), icscf1)
		r.in(icscf1, "udp", answer(f, 500))
		if r.cur() == nil || r.n() != 4 {
			t.Error("registration ended")
		}
	})
}

// Each value that the kernel or TS 33.203 §7.1 rule 3 needs to be new.
func TestIPsecClash(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newSecRig(t)
		r.up("7002", 7002) // port 7002, SPIs 1234 and 1235
		for _, c := range []struct {
			port       uint16
			spic, spis uint32
			want       bool
		}{{7050, 5000, 5001, false}, {7002, 5000, 5001, true}, {7050, 1234, 5001, true}, {7050, 5000, 1235, true}, {7050, 1235, 5001, true}, {7050, 5000, 1234, true}} {
			r.p.store.mu.Lock()
			got := r.p.clash(phone.Addr(), secagree.Mechanism{PortC: c.port, PortS: 7003, SPIC: c.spic, SPIS: c.spis}) != nil
			r.p.store.mu.Unlock()
			if got != c.want {
				t.Errorf("%+v: %v", c, got)
			}
		}
	})
}

// A phone that has AES-GCM gets it, and all that we share (docs/quirks.md). When
// its list is cut on the way, the list it repeats under IPsec gives that away.
func TestIPsecShared(t *testing.T) {
	full := client("7002") + ",ipsec-3gpp;alg=null;ealg=aes-gcm;spi-c=1234;spi-s=1235;port-c=7002;port-s=7003"
	for _, cut := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			r := newSecRig(t)
			first := full
			if cut {
				first = client("7002")
			}
			f := r.to(r.at(phone, 5060, "udp", r.reg(false, "Security-Client", first)), icscf1)
			c := r.to(r.in(icscf1, "udp", r.challenge(f)), phone)
			list, _ := c.List("Security-Server")
			gcm := len(list) == 3 && strings.Contains(list[0], "q=0.9;alg=null;ealg=aes-gcm")
			if c.StatusCode != 401 || gcm == cut {
				t.Fatalf("%v", list)
			}
			out := r.at(netip.AddrPortFrom(phone.Addr(), 7002), protPort, "udp", r.reg(true, "Security-Client", full, "Security-Verify", strings.Join(list, ", ")))
			passed, refused := false, false
			for _, x := range out {
				passed = passed || x.m.Method == "REGISTER"
				refused = refused || x.m.StatusCode >= 400
			}
			if passed == cut || refused != cut || cut && r.cur() != nil {
				t.Errorf("cut %v: passed %v, refused %v", cut, passed, refused)
			}
		})
	}
}

// The Sonim XP5800 gives up after a 401 that lists AES-GCM, which it does not
// offer, and goes on when the list has only suites it offers (docs/quirks.md).
// This replays its real REGISTER and the I-CSCF's real 401.
// pcap: testdata/pcaps/volte-sonim-ipsec-gcm-gives-up.pcap frames 1-10 (it starts over)
// pcap: testdata/pcaps/volte-sonim-ipsec-shared-suites.pcap frames 1-6 (it goes on)
func TestSonimSharedSuites(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newSecRig(t)
		msgs, src, network := load(t, "volte-sonim-ipsec-gcm-gives-up.pcap")
		if !strings.Contains(msgs[0].Get("User-Agent"), "SONIM_XP5800") {
			t.Fatal("not the Sonim's REGISTER")
		}
		fwd := r.to(r.at(src[0], 5060, network[0], msgs[0]), icscf1)
		challenge := msgs[3].Clone()
		v, _ := fwd.List("Via")
		challenge.SetList("Via", v)
		c := r.to(r.in(src[3], network[3], challenge), netip.AddrPortFrom(src[0].Addr(), 5060))
		got, _ := c.List("Security-Server")
		if c.StatusCode != 401 || len(got) != 2 {
			t.Fatalf("%d %v", c.StatusCode, got)
		}
		// The suites of the 401 in the capture where the phone went on.
		good, _, _ := load(t, "volte-sonim-ipsec-shared-suites.pcap")
		want, _ := good[4].List("Security-Server")
		suite := regexp.MustCompile(`q=[0-9.]+;alg=[^;]+;ealg=[^;]+`)
		for i := range want {
			if g, w := suite.FindString(got[i]), suite.FindString(want[i]); g == "" || g != w {
				t.Errorf("suite %d: %q, want %q", i, g, w)
			}
		}
		// In the other capture, our 401 listed AES-GCM and the phone started over.
		bad, _ := msgs[4].List("Security-Server")
		if !strings.Contains(bad[0], "ealg=aes-gcm") || msgs[5].Method != "REGISTER" || msgs[5].Get("Authorization") != msgs[0].Get("Authorization") {
			t.Error("capture is not the one described")
		}
	})
}
