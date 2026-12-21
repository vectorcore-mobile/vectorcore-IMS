package mgcf

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"testing/synctest"

	"vectorcore-ims/internal/b2bua"
	"vectorcore-ims/internal/circuit"
	"vectorcore-ims/internal/h248"
	"vectorcore-ims/internal/isup"
	"vectorcore-ims/internal/m3ua"
	"vectorcore-ims/internal/sip"
	"vectorcore-ims/internal/transport"
	"vectorcore-ims/internal/txn"
)

// fakeGW answers H.248 like a media gateway: a new context is 7, the IMS
// termination ip/1, its address 192.0.2.99 port 30000.
type fakeGW struct {
	mu     sync.Mutex
	got    []string // each command: "Add tdm/e1_1/1", "Modify ip/1", ...
	locals []string // the Local descriptors asked for
	remote []string // the Remote descriptors sent
	fail   bool
}

func (g *fakeGW) Name() string { return "mgw1" }

func (g *fakeGW) Request(_ context.Context, actions []*h248.Action) (*h248.Transaction, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.fail {
		return &h248.Transaction{Kind: h248.Reply, Error: &h248.Error{Code: 510, Text: "Insufficient Resources"}}, nil
	}
	a := actions[0]
	out := &h248.Action{Context: a.Context}
	if out.Context == h248.Choose {
		out.Context = 7
	}
	for _, c := range a.Commands {
		term := c.Terms[0]
		desc := ""
		for _, d := range c.Desc {
			b, _ := h248.Encode(&h248.Message{Version: 2, MID: "x", Transactions: []*h248.Transaction{{Kind: h248.Request, ID: 1,
				Actions: []*h248.Action{{Context: 1, Commands: []*h248.Command{{Type: h248.NotifyToken, Terms: []string{"a"}, Desc: []*h248.Node{d}}}}}}}})
			desc += string(b)
		}
		g.got = append(g.got, fmt.Sprintf("%s %s %s", c.Type.Long, term, modeOf(desc)))
		rc := &h248.Command{Type: c.Type, Terms: []string{term}}
		if term == "$" {
			rc.Terms[0] = "ip/1"
		}
		if st := streamOf(c); st != nil {
			if l := st.Find(h248.LocalToken); l != nil {
				g.locals = append(g.locals, l.Raw)
				local := strings.Replace(strings.Replace(l.Raw, "IN IP4 $", "IN IP4 192.0.2.99", 1), "audio $", "audio 30000", 1)
				rc.Desc = []*h248.Node{h248.MediaDescriptor(h248.Stream{Local: []byte(local)})}
			}
			if r := st.Find(h248.RemoteToken); r != nil {
				g.remote = append(g.remote, r.Raw)
			}
		}
		out.Commands = append(out.Commands, rc)
	}
	return &h248.Transaction{Kind: h248.Reply, Actions: []*h248.Action{out}}, nil
}

func streamOf(c *h248.Command) *h248.Node {
	for _, d := range c.Desc {
		if d.Is(h248.MediaToken) {
			return d.Find(h248.StreamToken)
		}
	}
	return nil
}

func modeOf(desc string) string {
	for _, m := range []string{"SendReceive", "SendOnly", "ReceiveOnly", "cg/rt", "Signals{}"} {
		if strings.Contains(desc, m) {
			return m
		}
	}
	return "-"
}

func (g *fakeGW) took() string {
	synctest.Wait()
	g.mu.Lock()
	defer g.mu.Unlock()
	out := strings.Join(g.got, "; ")
	g.got = nil
	return out
}

// exchange is the far exchange on the circuits: what we send it.
type exchange struct {
	mu   sync.Mutex
	sent []string // "IAM 1", "REL 1", ...
	msgs []*isup.Message
}

func (x *exchange) take(t *testing.T, want string) *isup.Message {
	t.Helper()
	synctest.Wait()
	x.mu.Lock()
	defer x.mu.Unlock()
	if len(x.sent) == 0 || x.sent[0] != want {
		t.Fatalf("exchange got %v, want %s first", x.sent, want)
	}
	m := x.msgs[0]
	x.sent, x.msgs = x.sent[1:], x.msgs[1:]
	return m
}

func (x *exchange) none(t *testing.T) {
	t.Helper()
	synctest.Wait()
	x.mu.Lock()
	defer x.mu.Unlock()
	if len(x.sent) != 0 {
		t.Fatalf("exchange got %v", x.sent)
	}
}

type ss7Rig struct {
	*rig
	s   *SS7
	gw  *fakeGW
	ex  *exchange
	mgr *circuit.Manager
}

const exchangePC = 10 // 0-1-2; ours is 0-1-1 (9): we control the odd codes

func newSS7Rig(t *testing.T) *ss7Rig {
	cfg := sigtranConfig(t)
	cfg.SIGTRAN.Enabled, cfg.MEGACO.Enabled = true, true
	early := false
	cfg.Trunks = []TrunkConfig{{Name: "pstn", Circuits: "exchange1", Variant: "itu", Prefixes: []string{"+1"}, Preconditions: "pass", EarlyMedia: &early}}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	set, err := cfg.Settings()
	if err != nil {
		t.Fatal(err)
	}
	base := settings()
	base.Trunks, base.Media = set.Trunks, false
	ex := &exchange{}
	cc, err := cfg.Circuits(m3ua.ITU, isup.ITU, 9)
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.DiscardHandler)
	sig := &Signalling{format: m3ua.ITU, log: log}
	cc.Send = func(dpc uint32, _ uint8, data []byte) error {
		m, err := isup.Decode(isup.ITU, data[2:])
		if err != nil {
			t.Errorf("bad ISUP sent: %v", err)
			return nil
		}
		ex.mu.Lock()
		ex.sent = append(ex.sent, fmt.Sprintf("%s %d", m.Type, uint16(data[0])|uint16(data[1])<<8))
		ex.msgs = append(ex.msgs, m)
		ex.mu.Unlock()
		return nil
	}
	cc.OnMessage = sig.callMessage
	cc.FormatPC = func(v uint32) string { return fmt.Sprint(v) }
	cc.Log = log
	mgr, err := circuit.New(cc)
	if err != nil {
		t.Fatal(err)
	}
	sig.circuits = mgr

	r := &rig{t: t}
	n := &network{t: t, layers: map[netip.AddrPort]*txn.Layer{}, uas: map[netip.Addr]*ua{}}
	x, err := New(base, dns{}, nil, log)
	if err != nil {
		t.Fatal(err)
	}
	r.x = x
	r.e = b2bua.New(b2bua.Config{Resolve: x.Resolve}, x, log)
	s, err := NewSS7(cfg, sig, &Media{}, timers, log)
	if err != nil {
		t.Fatal(err)
	}
	gw := &fakeGW{}
	s.gateway = func(name string) mediaGateway {
		if name == "mgw1" {
			return gw
		}
		return nil
	}
	side := func(name string, a netip.AddrPort, out txn.Sender) *b2bua.Side {
		sd := &b2bua.Side{Name: name, Wire: out, Contact: "sip:" + a.String() + ";transport=tcp", Timers: timers}
		l, err := txn.New(txn.Config{SentBy: a, MaxTransactions: 100, ServerTimers: func(transport.Source) txn.Timers { return timers }},
			out, r.e.Core(sd), log)
		if err != nil {
			t.Fatal(err)
		}
		sd.Layer = l
		n.layers[a] = l
		return sd
	}
	inside := side("inside", inAddr, wire{n, inAddr})
	outside := side("outside", outAddr, s.Sender(wire{n, outAddr}))
	x.Attach(r.e, inside, outside)
	s.Attach(n.layers[outAddr], outAddr)
	mk := func(name, addr string) *ua {
		u := &ua{n: n, t: t, name: name, addr: netip.MustParseAddrPort(addr)}
		n.uas[u.addr.Addr()] = u
		return u
	}
	r.bgcf, r.icscf1, r.i2 = mk("bgcf", "10.0.0.30:5060"), mk("icscf1", "10.0.0.40:5060"), mk("icscf2", "10.0.0.41:5060")
	sr := &ss7Rig{rig: r, s: s, gw: gw, ex: ex, mgr: mgr}
	// The exchange is reachable: every circuit is reset (GRS), and it agrees.
	mgr.Resume(exchangePC)
	ex.take(t, "GRS 1")
	rs, _ := isup.Range{Circuits: 31, Status: make([]bool, 31)}.Encode()
	gra := &isup.Message{Type: isup.GRA}
	gra.Set(isup.RangeAndStatus, rs)
	sr.recv(1, gra)
	return sr
}

func (r *ss7Rig) close() {
	r.e.Close()
	r.s.Close()
	synctest.Wait()
}

// recv is a message from the exchange on a circuit.
func (r *ss7Rig) recv(cic uint16, m *isup.Message) {
	r.t.Helper()
	b, err := isup.Encode(isup.ITU, m)
	if err != nil {
		r.t.Fatal(err)
	}
	if err := r.mgr.Receive(exchangePC, append([]byte{byte(cic), byte(cic >> 8)}, b...)); err != nil {
		r.t.Fatal(err)
	}
	synctest.Wait()
}

func idle(t *testing.T, mgr *circuit.Manager, cic uint16) bool {
	t.Helper()
	synctest.Wait()
	l, _ := mgr.Circuits("exchange1")
	for _, c := range l {
		if c.CIC == cic {
			return len(c.State) == 1 && c.State[0] == "idle"
		}
	}
	return false
}

const sdpPhone = "v=0\r\no=- 1 1 IN IP4 10.0.0.10\r\ns=-\r\nc=IN IP4 10.0.0.10\r\nt=0 0\r\n" +
	"m=audio 4000 RTP/AVP 96 97 8\r\na=rtpmap:96 AMR-WB/16000\r\na=rtpmap:97 telephone-event/16000\r\na=rtpmap:8 PCMA/8000\r\n" +
	"a=curr:qos local none\r\na=des:qos mandatory local sendrecv\r\nm=video 0 RTP/AVP 99\r\n"

func TestSS7FromIMS(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newSS7Rig(t)
		defer r.close()
		send(r.bgcf, inAddr, requestN("INVITE", "tel:+12025551234", "10.0.0.30:5060", sipCallerH, 1, "", fromIMS, sdpPhone))
		// TS 29.163 §9.2.2.3: the gateway first (TDM both ways, IMS backward),
		// then the IAM on the circuit we control.
		if g := r.gw.took(); g != "Add tdm/e1_1/1 SendReceive; Add $ SendOnly" {
			t.Fatalf("gateway: %s", g)
		}
		local, remote := r.gw.locals[0], r.gw.remote[0]
		if local != "v=0\r\nc=IN IP4 $\r\nm=audio $ RTP/AVP 96 8\r\na=rtpmap:96 AMR-WB/16000\r\na=rtpmap:8 PCMA/8000\r\n" {
			t.Errorf("Local %q", local)
		}
		if remote != "v=0\r\nc=IN IP4 10.0.0.10\r\nm=audio 4000 RTP/AVP 96 8\r\na=rtpmap:96 AMR-WB/16000\r\na=rtpmap:8 PCMA/8000\r\n" {
			t.Errorf("Remote %q", remote)
		}
		iam := r.ex.take(t, "IAM 1")
		if n := number(t, iam, isup.CalledPartyNumber); n.Digits != "2025551234" {
			t.Errorf("called %+v", n)
		}
		r.bgcf.none()

		// ACM, subscriber free: 180 (Q.1912.5 table 6-30), with the gateway's
		// address.
		bci := isup.BackwardCall{CalledStatus: 1}.Encode()
		a := &isup.Message{Type: isup.ACM}
		a.Add(isup.BackwardCallIndicators, bci)
		r.recv(1, a)
		p := r.bgcf.expect("180 INVITE")
		if !strings.Contains(string(p.Body), "c=IN IP4 192.0.2.99") || !strings.Contains(string(p.Body), "m=audio 30000 RTP/AVP 96 8") ||
			!strings.Contains(string(p.Body), "m=video 0 RTP/AVP 99") {
			t.Errorf("180:\n%s", p.Bytes())
		}
		tag := tagOf(p.Get("To"))

		// ANM: both ways through, then 200.
		r.recv(1, &isup.Message{Type: isup.ANM})
		if g := r.gw.took(); g != "Modify ip/1 SendReceive" {
			t.Fatalf("gateway: %s", g)
		}
		ok := r.bgcf.expect("200 INVITE")
		if !strings.Contains(string(ok.Body), "192.0.2.99") {
			t.Errorf("200:\n%s", ok.Bytes())
		}
		send(r.bgcf, inAddr, requestN("ACK", "sip:10.0.0.1:5060", "10.0.0.30:5060", sipCallerH, 1, tag, "", ""))
		if c := r.s.Calls(); len(c) != 1 || c[0].CIC != 1 || !c[0].Outgoing {
			t.Errorf("calls %+v", c)
		}

		// The phone hangs up: REL (cause 16), context gone; idle at RLC.
		send(r.bgcf, inAddr, requestN("BYE", "sip:10.0.0.1:5060", "10.0.0.30:5060", sipCallerH, 2, tag, "", ""))
		r.bgcf.expect("200 BYE")
		rel := r.ex.take(t, "REL 1")
		if c, _ := rel.Get(isup.CauseIndicators); len(c) < 2 || c[1]&0x7F != causeNormal {
			t.Errorf("cause %x", c)
		}
		if g := r.gw.took(); g != "Subtract * -" {
			t.Fatalf("gateway: %s", g)
		}
		if idle(t, r.mgr, 1) {
			t.Fatal("idle before the RLC")
		}
		r.recv(1, &isup.Message{Type: isup.RLC})
		if !idle(t, r.mgr, 1) || len(r.s.Calls()) != 0 || r.s.Counters.Active.Load() != 0 || r.s.Counters.Answered.Load() != 1 {
			t.Fatalf("after RLC: calls %v active %d", r.s.Calls(), r.s.Counters.Active.Load())
		}
	})
}

func TestSS7FromIMSReleased(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newSS7Rig(t)
		defer r.close()
		send(r.bgcf, inAddr, requestN("INVITE", "tel:+12025551234", "10.0.0.30:5060", sipCallerH, 1, "", fromIMS, sdpPhone))
		r.gw.took()
		r.ex.take(t, "IAM 1")
		// The CS network refuses: user busy (17), REL, then RLC from us.
		b, _ := isup.Cause{Location: 2, Value: 17}.Encode()
		rel := &isup.Message{Type: isup.REL}
		rel.Add(isup.CauseIndicators, b)
		r.recv(1, rel)
		if g := r.gw.took(); g != "Subtract * -" {
			t.Fatalf("gateway: %s", g)
		}
		r.ex.take(t, "RLC 1")
		resp := r.bgcf.expect("486 INVITE")
		if !strings.Contains(resp.Get("Reason"), "cause=17") {
			t.Errorf("486:\n%s", resp.Bytes())
		}
		if !idle(t, r.mgr, 1) {
			t.Fatal("circuit not idle")
		}

		// No codec in common: 488, no circuit kept, nothing sent.
		only := strings.Replace(sdpPhone, "96 97 8", "18", 1)
		send(r.bgcf, inAddr, requestN("INVITE", "tel:+12025551234", "10.0.0.30:5060", strings.Replace(sipCallerH, "caller1", "c2", 1),
			1, "", strings.Replace(fromIMS, "abc", "abd", 1), only))
		r.bgcf.expect("488 INVITE")
		r.ex.none(t)
		if !idle(t, r.mgr, 1) {
			t.Fatal("circuit kept")
		}

		// The gateway refuses: 503 with cause 41, nothing on the circuit.
		r.gw.fail = true
		send(r.bgcf, inAddr, requestN("INVITE", "tel:+12025551234", "10.0.0.30:5060", strings.Replace(sipCallerH, "caller1", "c3", 1),
			1, "", strings.Replace(fromIMS, "abc", "abe", 1), sdpPhone))
		if resp := r.bgcf.expect("503 INVITE"); !strings.Contains(resp.Get("Reason"), "cause=41") {
			t.Errorf("503:\n%s", resp.Bytes())
		}
		r.ex.none(t)
		if r.s.Counters.Active.Load() != 0 || r.s.Counters.Failed.Load() != 1 {
			t.Errorf("active %d failed %d", r.s.Counters.Active.Load(), r.s.Counters.Failed.Load())
		}
	})
}

func TestSS7FromCS(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newSS7Rig(t)
		defer r.close()
		iam := &isup.Message{Type: isup.IAM}
		iam.Add(isup.NatureOfConnectionIndicators, []byte{0})
		iam.Add(isup.ForwardCallIndicators, []byte{0x60, 0x01})
		iam.Add(isup.CallingPartysCategory, []byte{10})
		iam.Add(isup.TransmissionMediumRequirement, []byte{3})
		called, _ := isup.Number{Nature: isup.NatureNational, Plan: isup.PlanE164, Digits: "2025550001"}.Encode()
		iam.Add(isup.CalledPartyNumber, called)
		r.recv(2, iam)
		// §9.2.3.3: TDM both ways, IMS termination receiving only, our codecs.
		if g := r.gw.took(); g != "Add tdm/e1_1/2 SendReceive; Add $ ReceiveOnly" {
			t.Fatalf("gateway: %s", g)
		}
		if l := r.gw.locals[0]; !strings.HasPrefix(l, "v=0\r\nc=IN IP4 $\r\nm=audio $ RTP/AVP 96 97 8 0 98\r\na=rtpmap:96 AMR-WB/16000\r\n") {
			t.Errorf("Local %q", l)
		}
		inv := r.icscf1.expect("INVITE")
		if inv.RequestURI != "tel:+12025550001" || !strings.Contains(string(inv.Body), "c=IN IP4 192.0.2.99") ||
			!strings.Contains(string(inv.Body), "m=audio 30000 RTP/AVP 96 97 8 0 98") || strings.Contains(string(inv.Bytes()), "100::") {
			t.Errorf("INVITE:\n%s", inv.Bytes())
		}

		// 180: ACM on the circuit, ringing tone (no early media).
		r.icscf1.reply(inAddr, inv, 180, "", "")
		acmMsg := r.ex.take(t, "ACM 2")
		if b, _ := acmMsg.Get(isup.BackwardCallIndicators); len(b) != 2 {
			t.Errorf("ACM %+v", acmMsg)
		}
		if g := r.gw.took(); g != "Modify tdm/e1_1/2 cg/rt" {
			t.Fatalf("gateway: %s", g)
		}

		// 200: tone off, the phone's address, both ways, ANM, ACK.
		answer := "v=0\r\no=- 2 2 IN IP4 10.0.0.11\r\ns=-\r\nc=IN IP4 10.0.0.11\r\nt=0 0\r\nm=audio 5000 RTP/AVP 96 97\r\na=rtpmap:96 AMR-WB/16000\r\na=rtpmap:97 telephone-event/16000\r\n"
		r.icscf1.reply(inAddr, inv, 200, "", answer)
		if g := r.gw.took(); g != "Modify tdm/e1_1/2 Signals{}; Modify ip/1 SendReceive" {
			t.Fatalf("gateway: %s", g)
		}
		if rm := r.gw.remote[len(r.gw.remote)-1]; rm != "v=0\r\nc=IN IP4 10.0.0.11\r\nm=audio 5000 RTP/AVP 96\r\na=rtpmap:96 AMR-WB/16000\r\n" {
			t.Errorf("Remote %q", rm)
		}
		r.ex.take(t, "ANM 2")
		r.icscf1.expect("ACK")

		// The CS side hangs up: BYE with the cause, RLC once released.
		b, _ := isup.Cause{Location: 2, Value: 16}.Encode()
		rel := &isup.Message{Type: isup.REL}
		rel.Add(isup.CauseIndicators, b)
		r.recv(2, rel)
		bye := r.icscf1.expect("BYE")
		if !strings.Contains(bye.Get("Reason"), "cause=16") {
			t.Errorf("BYE:\n%s", bye.Bytes())
		}
		r.icscf1.reply(inAddr, bye, 200, "", "")
		if g := r.gw.took(); g != "Subtract * -" {
			t.Fatalf("gateway: %s", g)
		}
		r.ex.take(t, "RLC 2")
		if !idle(t, r.mgr, 2) || r.s.Counters.Active.Load() != 0 {
			t.Fatal("not idle")
		}
	})
}

func TestSS7FromCSRefused(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newSS7Rig(t)
		defer r.close()
		iam := &isup.Message{Type: isup.IAM}
		iam.Add(isup.NatureOfConnectionIndicators, []byte{0})
		iam.Add(isup.ForwardCallIndicators, []byte{0x60, 0x01})
		iam.Add(isup.CallingPartysCategory, []byte{10})
		iam.Add(isup.TransmissionMediumRequirement, []byte{3})
		called, _ := isup.Number{Nature: isup.NatureNational, Plan: isup.PlanE164, Digits: "2025550001"}.Encode()
		iam.Add(isup.CalledPartyNumber, called)
		r.recv(3, iam)
		r.gw.took()
		inv := r.icscf1.expect("INVITE")
		// The IMS refuses: REL with the mapped cause; the gateway released.
		r.icscf1.reply(inAddr, inv, 486, "", "")
		r.icscf1.expect("ACK")
		rel := r.ex.take(t, "REL 3")
		if c, _ := rel.Get(isup.CauseIndicators); len(c) < 2 || c[1]&0x7F != 17 {
			t.Errorf("cause %x", c)
		}
		if g := r.gw.took(); g != "Subtract * -" {
			t.Fatalf("gateway: %s", g)
		}
		r.recv(3, &isup.Message{Type: isup.RLC})
		if !idle(t, r.mgr, 3) {
			t.Fatal("not idle")
		}

		// The CS side gives up while it rings: CANCEL with its cause.
		r.recv(5, iam)
		r.gw.took()
		inv = r.icscf1.expect("INVITE")
		r.icscf1.reply(inAddr, inv, 180, "", "")
		r.ex.take(t, "ACM 5")
		r.gw.took()
		b, _ := isup.Cause{Location: 2, Value: 16}.Encode()
		relIn := &isup.Message{Type: isup.REL}
		relIn.Add(isup.CauseIndicators, b)
		r.recv(5, relIn)
		cancel := r.icscf1.expect("CANCEL")
		if !strings.Contains(cancel.Get("Reason"), "cause=16") {
			t.Errorf("CANCEL:\n%s", cancel.Bytes())
		}
		r.icscf1.reply(inAddr, cancel, 200, "", "")
		r.icscf1.reply(inAddr, inv, 487, "", "")
		r.icscf1.expect("ACK")
		r.ex.take(t, "RLC 5")
		if !idle(t, r.mgr, 5) || r.s.Counters.Active.Load() != 0 {
			t.Fatal("not idle")
		}

		// A dual seizure on a circuit we control: their IAM is ignored.
		send(r.bgcf, inAddr, requestN("INVITE", "tel:+12025551234", "10.0.0.30:5060", sipCallerH, 1, "", fromIMS, sdpPhone))
		r.gw.took()
		r.ex.take(t, "IAM 1")
		r.recv(1, iam)
		r.ex.none(t)
		r.icscf1.none()
		if c := r.s.Calls(); len(c) != 1 || !c[0].Outgoing {
			t.Errorf("calls %+v", c)
		}
	})
}

func TestSS7Pieces(t *testing.T) {
	if _, err := mgwCodecs(nil); err == nil {
		t.Error("no codecs taken")
	}
	l, err := mgwCodecs([]string{"PCMA/8000", "AMR/8000", "L16/8000/2"})
	if err != nil || l[0].pt != 8 || l[1].pt != 96 || l[2].pt != 97 || l[2].chans != "2" {
		t.Fatalf("%+v %v", l, err)
	}
	for _, bad := range [][]string{{"PCMA"}, {"PCMA/x"}, {"PCMA/8000", "pcma/8000"}, {"a b/8000"}} {
		if _, err := mgwCodecs(bad); err == nil {
			t.Errorf("%v taken", bad)
		}
	}
	terms, err := expandTerms([]string{"tdm/s_2/e1_17/1-3", "tdm/e1_2/5"})
	if err != nil || strings.Join(terms, ",") != "tdm/s_2/e1_17/1,tdm/s_2/e1_17/2,tdm/s_2/e1_17/3,tdm/e1_2/5" {
		t.Fatalf("%v %v", terms, err)
	}
	for _, bad := range []string{"tdm", "tdm/e1_1/01-3", "tdm/e1_1/3-1", "tdm/*/1", "tdm/e1_1/x"} {
		if _, err := expandTerms([]string{bad}); err == nil {
			t.Errorf("%q taken", bad)
		}
	}
	a, b := ss7Address("exchange1"), ss7Address("exchange2")
	if a == b || !ss7Prefix.Contains(a.Addr()) || ss7URI(a) != "sip:["+a.Addr().String()+"]:5060;transport=tcp" {
		t.Errorf("%v %v", a, b)
	}
	// Nothing for 100::/64 leaves over the network.
	s := &SS7{trunks: map[netip.Addr]*ss7Trunk{}}
	failed := make(chan error, 1)
	s.Sender(nil).Send(transport.Dest{Addr: netip.MustParseAddrPort("[100::5]:5060")}, nil, func(err error) { failed <- err })
	if err := <-failed; err != errNoTrunk {
		t.Error(err)
	}
	_ = sip.NewTag
}

func TestCircuitMediaConfig(t *testing.T) {
	c := sigtranConfig(t)
	c.SIGTRAN.Enabled, c.MEGACO.Enabled = true, true
	early := false
	c.Trunks = append(c.Trunks, TrunkConfig{Name: "pstn", Circuits: "exchange1", Variant: "itu", Preconditions: "pass", EarlyMedia: &early})
	gm, err := c.CircuitMedia()
	if err != nil || gm["exchange1"].Gateway != "mgw1" || gm["exchange1"].Terms[31] != "tdm/e1_1/31" {
		t.Fatalf("%+v %v", gm, err)
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	for want, f := range map[string]func(*Config){
		"2 names for 31":       func(c *Config) { c.SIGTRAN.Circuits[0].Terminations = []string{"tdm/e1_1/1-2"} },
		"is no megaco gateway": func(c *Config) { c.SIGTRAN.Circuits[0].Gateway = "x" },
		"need a gateway": func(c *Config) {
			c.SIGTRAN.Circuits[0].Gateway = ""
		},
		"variant must be sigtran's": func(c *Config) { c.Trunks[len(c.Trunks)-1].Variant = "ansi" },
		"is no sigtran circuit":     func(c *Config) { c.Trunks[len(c.Trunks)-1].Circuits = "nope" },
		"megaco.codecs":             func(c *Config) { c.MEGACO.Codecs = nil },
		"no addresses or uri":       func(c *Config) { c.Trunks[len(c.Trunks)-1].URI = "sip:x" },
		"also of trunk": func(c *Config) {
			c.Trunks = append(c.Trunks, c.Trunks[len(c.Trunks)-1])
			c.Trunks[len(c.Trunks)-1].Name = "other"
		},
		"t1 ": func(c *Config) { c.SIGTRAN.ISUPTimers.T1 = 0 },
	} {
		c := sigtranConfig(t)
		c.SIGTRAN.Enabled, c.MEGACO.Enabled = true, true
		c.Trunks = append(c.Trunks, TrunkConfig{Name: "pstn", Circuits: "exchange1", Variant: "itu", Preconditions: "pass", EarlyMedia: &early})
		f(c)
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", want, err)
		}
	}
}
