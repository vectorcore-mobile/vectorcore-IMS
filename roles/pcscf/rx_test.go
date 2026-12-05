package pcscf

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"vectorcore-ims/internal/diameter/codec"
	"vectorcore-ims/internal/rx"
	"vectorcore-ims/internal/sdp"
	"vectorcore-ims/internal/sip"
)

// pcrf is a PCRF that answers what it is told to.
type pcrf struct {
	mu   sync.Mutex
	got  []*codec.Message
	code uint32
	err  error
	wait time.Duration
	c    *rx.Client
	down bool // no connection to it
}

func (p *pcrf) Up() bool { p.mu.Lock(); defer p.mu.Unlock(); return !p.down }

func (p *pcrf) Request(ctx context.Context, m *codec.Message) (*codec.Message, error) {
	p.mu.Lock()
	p.got = append(p.got, m)
	code, err, wait := p.code, p.err, p.wait
	p.mu.Unlock()
	select {
	case <-time.After(wait):
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if err != nil {
		return nil, err
	}
	b := codec.NewAnswer(m).Add(codec.NewString(codec.CodeOriginHost, 0, 0x40, "pcrf1"))
	if code >= 5060 { // TS 29.214 §5.5
		g, _ := codec.NewGrouped(codec.CodeExperimentalResult, 0, 0x40, []*codec.AVP{codec.NewUint32(codec.CodeExperimentalResultCode, 0, 0x40, code)})
		return b.Add(g).Build(), nil
	}
	return b.Add(codec.NewUint32(codec.CodeResultCode, 0, 0x40, code)).Build(), nil
}

// count returns how many AA-Requests and Session-Terminations came.
func (p *pcrf) count() (aar, str int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, m := range p.got {
		switch m.Header.CommandCode {
		case 265:
			aar++
		case 275:
			str++
		}
	}
	return
}

func (p *pcrf) expect(t *testing.T, aar, str int) {
	t.Helper()
	synctest.Wait()
	if a, s := p.count(); a != aar || s != str {
		t.Errorf("%d AA-Requests and %d terminations, want %d and %d", a, s, aar, str)
	}
}

func (p *pcrf) abort(m *codec.Message) *codec.Message {
	req := codec.NewRequest(274, rx.AppID).Add(m.FindAVP(codec.CodeSessionID, 0), codec.NewUint32(500, codec.Vendor3GPP, 0x40, 0))
	return p.c.Handle(req.Build())
}

func newRxRig(t *testing.T, noAnswer string) (*rig, *pcrf) {
	return rxRig(t, func(s *Settings) { s.RxNoAnswer, s.RxReleaseWait = noAnswer, time.Second }, &pcrf{code: 2001})
}

func rxRig(t *testing.T, change func(*Settings), f *pcrf) (*rig, *pcrf) {
	r := newRig(t, change)
	c, err := rx.New(rx.Config{LocalFQDN: "pcscf", LocalRealm: "ims", DestinationRealm: "epc", AnswerTimeout: 3 * time.Second}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	f.c = c
	c.Attach(f)
	if err := r.p.UseRx(c); err != nil {
		t.Fatal(err)
	}
	r.register()
	return r, f
}

const farSDP = "v=0\r\no=- 1 1 IN IP4 198.18.25.105\r\ns=-\r\nc=IN IP4 198.18.25.105\r\nt=0 0\r\n" +
	"m=audio 11760 RTP/AVP 104\r\nb=AS:41\r\na=rtpmap:104 AMR-WB/16000\r\n"

func withSDP(m *sip.Message, body string) *sip.Message {
	m.Set("Content-Type", "application/sdp")
	m.Body = []byte(body)
	return m
}

// outgoing sends the captured INVITE of the iPhone.
func outgoing(r *rig) *sip.Message {
	msgs, _, _ := load(r.t, "volte-iphone-mo-remote-bye.pcap")
	return r.to(r.in(phone, "tcp", msgs[19]), sAddr)
}

func okFor(inv *sip.Message) *sip.Message {
	ok := answer(inv, 200, "Contact", "<sip:198.18.25.105:5060>")
	ok.Prepend("Record-Route", "<sip:mo@198.18.25.52;lr>")
	return withSDP(ok, farSDP)
}

// callOnly drops our own reg-event SUBSCRIBE, which nobody answers here.
func callOnly(in []sent) (out []sent) {
	for _, s := range in {
		if s.m.Method != "SUBSCRIBE" {
			out = append(out, s)
		}
	}
	return
}

func flows(m *codec.Message) (out []string) {
	for _, mc := range m.FindAVPs(517, codec.Vendor3GPP) {
		list, _ := codec.DecodeGrouped(mc)
		for _, s := range list {
			if s.Code == 519 {
				subs, _ := codec.DecodeGrouped(s)
				for _, x := range subs {
					if x.Code == 507 {
						out = append(out, string(x.Data))
					}
				}
			}
		}
	}
	return
}

// pcap: testdata/pcaps/volte-iphone-mo-remote-bye.pcap frames 1-33
func TestRxOutgoingCall(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, f := newRxRig(t, rxContinue)
		f.expect(t, 0, 0)
		inv := outgoing(r)
		f.expect(t, 0, 0)
		ring := withSDP(answer(inv, 183, "Contact", "<sip:198.18.25.105:5060>", "Feature-Caps", `*;+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel"`), farSDP)
		r.to(r.in(sAddr, "tcp", ring), phone)
		f.expect(t, 1, 0)
		out := r.to(r.in(sAddr, "tcp", okFor(inv)), phone)
		f.expect(t, 1, 0) // unchanged: not sent again
		a := f.got[0]
		if v := a.FindAVP(8, 0); v == nil || string(v.Data) != string(phone.Addr().AsSlice()) {
			t.Error("wrong phone address")
		}
		if v := a.FindAVP(504, codec.Vendor3GPP); v == nil || string(v.Data) != "urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel" {
			t.Error("no service identifier")
		}
		want := []string{"permit in 17 from 198.18.3.50 to 198.18.25.105 11760", "permit out 17 from 198.18.25.105 to 198.18.3.50 49120",
			"permit in 17 from 198.18.3.50 to 198.18.25.105 11761", "permit out 17 from 198.18.25.105 to 198.18.3.50 49121"}
		if got := flows(a); strings.Join(got, "|") != strings.Join(want, "|") {
			t.Errorf("flows: %q", got)
		}
		msgs, _, _ := load(t, "volte-iphone-mo-remote-bye.pcap")
		bye := msgs[29].Clone()
		rr, _ := uris(out, "Record-Route")
		bye.SetList("Route", bracket(rr[len(rr)-1:]))
		bye.Set("From", out.Get("To"))
		b := r.to(r.in(sAddr, "udp", bye), phone)
		f.expect(t, 1, 0)
		r.in(phone, "udp", sip.NewResponse(b, 200, "x"))
		f.expect(t, 1, 1)
		if v := f.got[1].FindAVP(codec.CodeDestinationHost, 0); v == nil || string(v.Data) != "pcrf1" {
			t.Error("termination does not name the server that answered")
		}
		if f.c.Open() != 0 {
			t.Error("session left")
		}
	})
}

// pcap: testdata/pcaps/volte-iphone-nokia-calls.pcap frames 28-40
func TestRxIncomingCall(t *testing.T) {
	for _, refuse := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			r, f := newRxRig(t, rxContinue)
			msgs, _, _ := load(t, "volte-iphone-nokia-calls.pcap")
			inv := withSDP(msgs[27].Clone(), farSDP)
			inv.Set("Route", r.path())
			inv.Set("P-Asserted-Service", "urn:urn-7:3gpp-service.ims.icsi.mmtel")
			to := r.to(r.in(sAddr, "udp", inv), phone)
			ok := withSDP(answer(to, 200, "Contact", "<sip:198.18.3.50:5060>"), strings.NewReplacer("198.18.25.105", "198.18.3.50", "11760", "49120").Replace(farSDP))
			ok.Set("To", to.Get("To")+";tag=ue")
			if refuse {
				f.code = 5063
			}
			out := r.in(phone, "udp", ok)
			back := r.to(out, sAddr)
			if !refuse {
				if back.StatusCode != 200 || string(f.got[0].FindAVP(504, codec.Vendor3GPP).Data) != "urn:urn-7:3gpp-service.ims.icsi.mmtel" {
					t.Error("not passed on")
				}
				if got := flows(f.got[0])[0]; got != "permit in 17 from 198.18.3.50 to 198.18.25.105 11760" {
					t.Error(got)
				}
				// The registration ends: so does the Rx session.
				r.p.store.end(r.p.store.source(at(phone)), "test")
				f.expect(t, 1, 1)
				return
			}
			if back.StatusCode != 500 {
				t.Errorf("%d", back.StatusCode)
			}
			var kinds []string
			for _, s := range out {
				if s.d.Addr == phone {
					kinds = append(kinds, s.m.Method)
				}
			}
			if strings.Join(kinds, " ") != "ACK BYE" {
				t.Errorf("to the phone: %q", kinds)
			}
			f.expect(t, 1, 0)
			if _, d := r.p.Counts(); d != 0 || f.c.Open() != 0 {
				t.Error("left behind")
			}
		})
	}
}

func TestRxRefusedWhileRinging(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, f := newRxRig(t, rxContinue)
		inv := outgoing(r)
		f.code = 5063
		out := r.in(sAddr, "tcp", withSDP(answer(inv, 183), farSDP))
		if r.to(out, phone).StatusCode != 500 || r.to(out, sAddr).Method != "CANCEL" {
			t.Error("not cancelled")
		}
		// The 200 crossed the CANCEL: it is ended, not passed on.
		out = r.in(sAddr, "tcp", okFor(inv))
		var kinds []string
		for _, s := range out {
			kinds = append(kinds, s.m.Method)
		}
		if strings.Join(kinds, " ") != "ACK BYE" || out[1].m.Get("Route") != "<sip:mo@198.18.25.52;lr>" || out[1].m.RequestURI != "sip:198.18.25.105:5060" {
			t.Errorf("%q", kinds)
		}
		if k := r.in(sAddr, "tcp", okFor(inv)); len(k) != 1 || k[0].m.Method != "ACK" {
			t.Error("repeated 200 must only be acknowledged")
		}
		if _, d := r.p.Counts(); d != 0 {
			t.Error("dialog left")
		}
		f.expect(t, 1, 0)
	})
}

func TestRxNoAnswer(t *testing.T) {
	for _, c := range []struct {
		policy string
		code   int
	}{{rxContinue, 200}, {rxReject, 500}} {
		synctest.Test(t, func(t *testing.T) {
			r, f := newRxRig(t, c.policy)
			inv := outgoing(r)
			f.err = errors.New("no peer")
			if got := r.to(r.in(sAddr, "tcp", okFor(inv)), phone).StatusCode; got != c.code {
				t.Errorf("%s: %d", c.policy, got)
			}
			f.err = nil
			// The PCRF may have it, so it is closed.
			r.p.Close()
			f.expect(t, 1, 1)
		})
	}
}

// A slow PCRF holds back only that call, and keeps its order.
func TestRxSlow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, f := newRxRig(t, rxContinue)
		inv := outgoing(r)
		f.wait = time.Second
		if out := r.in(sAddr, "tcp", withSDP(answer(inv, 183), farSDP)); len(out) != 0 {
			t.Error("not held")
		}
		if out := r.in(sAddr, "tcp", okFor(inv)); len(out) != 0 {
			t.Error("200 overtook the 183")
		}
		r.to(r.in(icscf1, "udp", request("OPTIONS", icscf1.String())), icscf1)
		time.Sleep(1100 * time.Millisecond)
		synctest.Wait()
		out := callOnly(r.take())
		if len(out) != 2 || out[0].m.StatusCode != 183 || out[1].m.StatusCode != 200 {
			t.Fatalf("%d messages", len(out))
		}
	})
}

// A cancelled call closes its session (Kamailio left it open).
func TestRxCancelled(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, f := newRxRig(t, rxContinue)
		inv := outgoing(r)
		r.in(sAddr, "tcp", withSDP(answer(inv, 183), farSDP))
		r.in(sAddr, "tcp", answer(inv, 487))
		f.expect(t, 1, 1)
	})
}

func TestRxAbort(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, f := newRxRig(t, rxContinue)
		inv := outgoing(r)
		r.in(sAddr, "tcp", okFor(inv))
		f.expect(t, 1, 0)
		a := f.abort(f.got[0])
		if v, _ := a.FindAVP(codec.CodeResultCode, 0).Uint32(); v != 2001 {
			t.Error(v)
		}
		f.expect(t, 1, 1)
		time.Sleep(2 * time.Second)
		synctest.Wait()
		// UDP repeats an unanswered request; only the first counts here.
		out := callOnly(r.take())
		if len(out) == 0 || out[0].m.Method != "BYE" || out[0].d.Addr != sAddr || out[0].m.Get("Reason") != "SIP;cause=503" ||
			out[0].m.Get("Route") != "<sip:mo@198.18.25.52;lr>" || out[0].m.RequestURI != "sip:198.18.25.105:5060" ||
			out[0].m.Get("From") != inv.Get("From") {
			t.Fatalf("%d messages", len(out))
		}
		// TS 24.229 §5.2.8.1.3 — a request on a call we are releasing.
		rr, _ := uris(inv, "Record-Route")
		late := request("INFO", sAddr.String(), "From", out[0].m.Get("To"), "To", out[0].m.Get("From"), "Call-ID", inv.Get("Call-ID"), "Route", "<"+rr[0]+">")
		if code := r.to(r.in(sAddr, "udp", late), sAddr).StatusCode; code != 481 {
			t.Error(code)
		}
		r.in(sAddr, "udp", sip.NewResponse(out[0].m, 200, "x"))
		if _, n := r.p.Counts(); n != 0 {
			t.Errorf("%d dialogs", n)
		}
		f.expect(t, 1, 1)
		if v, _ := f.abort(f.got[0]).FindAVP(codec.CodeResultCode, 0).Uint32(); v != 5002 {
			t.Error("unknown session accepted")
		}
	})
}

func TestRxAbortWhileRinging(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, f := newRxRig(t, rxContinue)
		inv := outgoing(r)
		r.in(sAddr, "tcp", withSDP(answer(inv, 183), farSDP))
		f.abort(f.got[0])
		time.Sleep(1100 * time.Millisecond)
		synctest.Wait()
		out := callOnly(r.take())
		if c := r.to(out, sAddr); r.to(out, phone).StatusCode != 500 || c.Method != "CANCEL" || c.Get("Reason") != "SIP;cause=503" {
			t.Error("not cancelled")
		}
		f.expect(t, 1, 1)
	})
}

// TS 29.214 A.3 — two far sides ring, one answers.
func TestRxForking(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, f := newRxRig(t, rxContinue)
		inv := outgoing(r)
		other := strings.Replace(farSDP, "11760", "22000", 1)
		one, two := withSDP(answer(inv, 183), farSDP), withSDP(answer(inv, 183), other)
		two.Set("To", inv.Get("To")+";tag=two")
		r.in(sAddr, "tcp", one)
		r.in(sAddr, "tcp", two)
		f.expect(t, 2, 0)
		several := func(i int) bool { return f.got[i].FindAVP(523, codec.Vendor3GPP) != nil }
		if several(0) || !several(1) {
			t.Error("forking not marked")
		}
		ok := answer(inv, 200, "Contact", "<sip:198.18.25.105:5060>") // the first side, no SDP again
		r.in(sAddr, "tcp", ok)
		f.expect(t, 3, 0)
		if several(2) || !strings.Contains(flows(f.got[2])[0], "11760") {
			t.Error("final service information")
		}
	})
}

// The offer is in the 200 and the answer in the ACK (RFC 3261 §13.2.1); then a
// re-INVITE puts the call on hold.
func TestRxLateOfferAndHold(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, f := newRxRig(t, rxContinue)
		msgs, _, _ := load(t, "volte-iphone-mo-remote-bye.pcap")
		first := msgs[19].Clone()
		phoneSDP := string(first.Body)
		first.Body = nil
		inv := r.to(r.in(phone, "tcp", first), sAddr)
		out := r.to(r.in(sAddr, "tcp", okFor(inv)), phone)
		f.expect(t, 0, 0)
		rr, _ := uris(out, "Record-Route")
		ack := withSDP(msgs[27].Clone(), phoneSDP)
		ack.SetList("Route", bracket([]string{rr[1], rr[0]}))
		ack.Set("To", out.Get("To"))
		r.to(r.in(phone, "tcp", ack), sAddr)
		f.expect(t, 1, 0)
		hold := withSDP(request("INVITE", sAddr.String(), "From", out.Get("To"), "To", out.Get("From"), "Call-ID", out.Get("Call-ID"),
			"Contact", "<sip:198.18.25.106:5060>", "Route", "<"+rr[len(rr)-1]+">"), farSDP+"a=sendonly\r\n")
		in := r.to(r.in(sAddr, "udp", hold), phone)
		r.in(phone, "tcp", withSDP(answer(in, 200), strings.Replace(phoneSDP, "a=sendrecv", "a=recvonly", -1)))
		f.expect(t, 2, 0)
		mc, _ := codec.DecodeGrouped(f.got[1].FindAVP(517, codec.Vendor3GPP))
		for _, a := range mc {
			if a.Code == 511 {
				if v, _ := a.Uint32(); v != rx.EnabledDownlink {
					t.Errorf("flow status %d", v)
				}
			}
		}
		// The BYE after an abort goes to the new Contact.
		f.abort(f.got[0])
		time.Sleep(1100 * time.Millisecond)
		synctest.Wait()
		byes := 0
		for _, s := range r.take() {
			if s.m.Method == "BYE" {
				byes++
			}
			if s.m.Method == "BYE" && s.m.RequestURI != "sip:198.18.25.106:5060" {
				t.Error(s.m.RequestURI)
			}
		}
		if byes == 0 {
			t.Error("no BYE")
		}
	})
}

func TestMediaFor(t *testing.T) {
	parse := func(s string) []sdp.Media {
		m, err := sdp.Parse([]byte("v=0\r\n" + s))
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	const ue, far = "c=IN IP4 192.0.2.1\r\nm=audio 4000 RTP/AVP 0\r\n", "c=IN IP4 198.51.100.9\r\nm=audio 6000 RTP/AVP 0\r\n"
	for _, c := range []struct {
		name, offer, answer string
		fromUE              bool
		status              uint32
		flows, perFlow      int
	}{
		{"both ways", ue, far, true, rx.Enabled, 2, 2},
		{"answer recvonly from far", ue + "a=sendonly\r\n", far + "a=recvonly\r\n", true, rx.EnabledUplink, 2, 1},
		{"answer sendonly from far", ue, far + "a=sendonly\r\n", true, rx.EnabledDownlink, 2, 1},
		{"answer sendonly from UE", far, ue + "a=sendonly\r\n", false, rx.EnabledUplink, 2, 1},
		{"answer recvonly from UE", far, ue + "a=recvonly\r\n", false, rx.EnabledDownlink, 2, 1},
		{"inactive offer", ue + "a=inactive\r\n", far, true, rx.Disabled, 2, 2},
		{"mux", ue + "a=rtcp-mux\r\n", far + "a=rtcp-mux\r\na=recvonly\r\n", true, rx.Enabled, 1, 2},
		{"mux offered only", ue + "a=rtcp-mux\r\n", far, true, rx.Enabled, 2, 2},
		{"refused", ue, strings.Replace(far, "6000", "0", 1), true, rx.Removed, 0, 0},
	} {
		m, _ := mediaFor(parse(c.offer), parse(c.answer), c.fromUE, map[uint32]bool{})
		if len(m) != 1 || m[0].Status != c.status || len(m[0].Flows) != c.flows ||
			c.flows > 0 && len(m[0].Flows[0].Descriptions) != c.perFlow {
			t.Errorf("%s: %+v", c.name, m)
		}
	}
	both := map[uint32]bool{}
	mediaFor(parse(ue), parse(far), true, both)
	if m, _ := mediaFor(parse(ue), parse(far+"a=sendonly\r\n"), true, both); len(m[0].Flows[0].Descriptions) != 2 {
		t.Error("NOTE 3: both directions must stay")
	}
	m, _ := mediaFor(parse(ue+"b=AS:30\r\nb=RR:1\r\n"), parse(far+"b=AS:41\r\nb=RR:2000\r\nb=RS:600\r\n"), true, both)
	if *m[0].MaxUL != 41000 || *m[0].MaxDL != 30000 || *m[0].RR != 2000 || *m[0].RS != 600 {
		t.Errorf("bandwidth: %+v", m[0])
	}
	m, _ = mediaFor(parse(ue+"b=AS:30\r\na=rtcp-mux\r\n"), parse(far+"b=AS:40\r\nb=RR:5\r\na=rtcp-mux\r\n"), true, both)
	if *m[0].MaxDL != 31500 || *m[0].MaxUL != 40005 {
		t.Error("mux bandwidth")
	}
	if m[0].CodecData[0] != "uplink\noffer\nm=audio 4000 RTP/AVP 0\na=rtcp-mux\n" {
		t.Errorf("%q", m[0].CodecData[0])
	}
	if m, _ := mediaFor(parse("c=IN IP6 2001:db8::1\r\nm=audio 4000 RTP/AVP 0\r\n"), parse("c=IN IP6 2001:db8::9\r\nm=audio 6000 RTP/AVP 0\r\n"), true, both); m[0].Flows[0].Descriptions[0] != "permit in 17 from any to 2001:db8::9 6000" {
		t.Error(m[0].Flows[0].Descriptions)
	}
}

func FuzzMedia(f *testing.F) {
	f.Add([]byte(farSDP), []byte(farSDP), true)
	f.Fuzz(func(t *testing.T, a, b []byte, fromUE bool) {
		x, _ := sdp.Parse(a)
		y, _ := sdp.Parse(b)
		m, _ := mediaFor(x, y, fromUE, map[uint32]bool{})
		for _, c := range m {
			for _, fl := range c.Flows {
				for _, d := range fl.Descriptions {
					if strings.ContainsAny(d, "\r\n\x00") || strings.Contains(d, "invalid") {
						t.Errorf("%q", d)
					}
				}
			}
		}
	})
}

// Refused only at the answer: too late for CANCEL.
func TestRxRefusedAtAnswer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, f := newRxRig(t, rxContinue)
		inv := outgoing(r)
		r.in(sAddr, "tcp", answer(inv, 180))
		f.code = 5063
		var kinds []string
		for _, s := range callOnly(r.in(sAddr, "tcp", okFor(inv))) {
			if s.d.Addr == sAddr {
				kinds = append(kinds, s.m.Method)
			}
		}
		if strings.Join(kinds, " ") != "ACK BYE" {
			t.Errorf("%q", kinds)
		}
	})
}

// With rx.no_answer reject and no PCRF connected, a new call is turned away
// before it rings, both ways; an emergency call and a continue policy go on.
func TestRxDownTurnsCallsAway(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, f := rxRig(t, func(s *Settings) { emergencyOn(s); s.RxNoAnswer = rxReject }, &pcrf{code: 2001, down: true})
		out := r.in(phone, "udp", request("INVITE", phone.String(), "Route", "<"+scscf+">", "Contact", "<sip:198.18.3.50>"))
		if got := r.to(out, phone); got == nil || got.StatusCode != 500 || sentTo(out, sAddr) {
			t.Errorf("call from the phone: %v", got)
		}
		mt := request("INVITE", sAddr.String(), "Route", r.path(), "Contact", "<sip:198.18.25.105>")
		mt.RequestURI = "sip:198.18.3.50:5060"
		out = r.in(sAddr, "udp", mt)
		if got := r.to(out, sAddr); got == nil || got.StatusCode != 500 || sentTo(out, phone) {
			t.Errorf("call to the phone: %v", got)
		}
		if r.to(sosCall(r, "tel:911"), ecscf1) == nil {
			t.Error("emergency call turned away")
		}
		f.mu.Lock()
		f.down = false
		f.mu.Unlock()
		if r.to(r.in(phone, "udp", request("INVITE", phone.String(), "Route", "<"+scscf+">", "Contact", "<sip:198.18.3.50>")), sAddr) == nil {
			t.Error("call turned away with the PCRF back")
		}
	})
}

// sentTo reports whether a request went to a.
func sentTo(out []sent, a netip.AddrPort) bool {
	for _, x := range out {
		if x.m.IsRequest() && x.d.Addr == a {
			return true
		}
	}
	return false
}

// TS 24.229 §5.2.8.1.4 — calls still up when the registration ends are
// dropped without any SIP transaction (no BYE); the PCRF is told (NOTE).
func TestRegistrationEndDropsCalls(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, f := newRxRig(t, rxContinue)
		inv := outgoing(r)
		ring := withSDP(answer(inv, 183, "Contact", "<sip:198.18.25.105:5060>"), farSDP)
		r.to(r.in(sAddr, "tcp", ring), phone)
		r.to(r.in(sAddr, "tcp", okFor(inv)), phone)
		f.expect(t, 1, 0)
		if _, d := r.p.Counts(); d == 0 {
			t.Fatal("no call")
		}
		time.Sleep(48 * time.Hour) // longer than any registration in the capture
		synctest.Wait()
		for _, x := range r.take() {
			if x.m.IsRequest() && x.m.Method == "BYE" {
				t.Errorf("BYE sent to %s", x.d.Addr)
			}
		}
		if regs, d := r.p.Counts(); regs != 0 || d != 0 {
			t.Fatalf("%d registrations, %d calls left", regs, d)
		}
		f.expect(t, 1, 1)
	})
}
