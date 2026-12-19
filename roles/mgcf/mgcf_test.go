package mgcf

import (
	"bytes"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"vectorcore-ims/internal/config"
	"vectorcore-ims/internal/isup"
	"vectorcore-ims/internal/sip"
)

const sdpIn = "v=0\r\no=- 1 1 IN IP4 10.0.0.10\r\ns=-\r\nc=IN IP4 10.0.0.10\r\nt=0 0\r\nm=audio 4000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n"
const sdpOut = "v=0\r\no=- 1 1 IN IP4 10.0.0.20\r\ns=-\r\nc=IN IP4 10.0.0.20\r\nt=0 0\r\nm=audio 6000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n"

const sipCallerH = "From: <sip:+12025550001@ims.example>;tag=caller1\n"

func requestN(method, ruri, via, from string, cseq int, toTag, extra, body string) string {
	if toTag != "" {
		toTag = ";tag=" + toTag
	}
	s := method + " " + ruri + " SIP/2.0\n" +
		"Via: SIP/2.0/TCP " + via + ";branch=" + sip.NewBranch() + "\n" +
		"Max-Forwards: 60\n" + from +
		"To: <tel:+12025551234>" + toTag + "\n" +
		"Call-ID: call1@10.0.0.10\n" +
		fmt.Sprintf("CSeq: %d %s\n", cseq, method) +
		"Contact: <sip:" + via + ";transport=tcp>\n" + extra
	s = strings.ReplaceAll(s, "\n", "\r\n")
	if body != "" && !strings.Contains(extra, "Content-Type:") {
		s += "Content-Type: application/sdp\r\n"
	}
	return s + fmt.Sprintf("Content-Length: %d\r\n\r\n", len(body)) + body
}

func send(u *ua, to netip.AddrPort, s string) {
	u.t.Helper()
	m, err := sip.ParseDatagram([]byte(s))
	if err != nil {
		u.t.Fatal(err)
	}
	u.sendMsg(to, m)
}

// sipI is a body with a description and an ISUP message, and its type.
func sipI(t *testing.T, v isup.Variant, desc string, msg *isup.Message) (header, body string) {
	t.Helper()
	raw, err := isup.Encode(v, msg)
	if err != nil {
		t.Fatal(err)
	}
	var m sip.Message
	var d []byte
	if desc != "" {
		d = []byte(desc)
	}
	join(&m, d, raw, v)
	return "Content-Type: " + m.Get("Content-Type"), string(m.Body)
}

// carried is the ISUP message and the description in a message to a trunk.
func carried(t *testing.T, m *sip.Message, v isup.Variant) (*isup.Message, string) {
	t.Helper()
	b, err := split(m)
	if err != nil {
		t.Fatal(err)
	}
	if b.isup == nil {
		return nil, string(b.sdp)
	}
	x, err := isup.Decode(v, b.isup)
	if err != nil {
		t.Fatalf("%v\n%s", err, m.Bytes())
	}
	return x, string(b.sdp)
}

func wantType(t *testing.T, m *sip.Message, want isup.Type) *isup.Message {
	t.Helper()
	x, _ := carried(t, m, isup.ITU)
	if x == nil || x.Type != want {
		t.Fatalf("ISUP message %+v, want type %d in\n%s", x, want, m.Bytes())
	}
	return x
}

func number(t *testing.T, m *isup.Message, code isup.Code) isup.Number {
	t.Helper()
	b, ok := m.Get(code)
	if !ok {
		t.Fatalf("no parameter %#x", code)
	}
	n, err := isup.DecodeNumber(b)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func causeIn(t *testing.T, m *sip.Message) uint8 {
	t.Helper()
	b, _ := wantType(t, m, isup.REL).Get(isup.CauseIndicators)
	c, err := isup.DecodeCause(b)
	if err != nil {
		t.Fatal(err)
	}
	return c.Value
}

const fromIMS = "P-Asserted-Identity: <sip:+12025550001@ims.example>\nP-Early-Media: supported\nSupported: 100rel, precondition\n" +
	"P-Charging-Vector: icid-value=abc;orig-ioi=home.example\nP-Access-Network-Info: 3GPP-E-UTRAN-FDD;utran-cell-id-3gpp=1\nX-Own: 1\n"

func TestToTrunk(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, settings())
		defer r.e.Close()
		send(r.bgcf, inAddr, requestN("INVITE", "tel:+12025551234", "10.0.0.30:5060", sipCallerH, 1, "", fromIMS, sdpIn))
		inv := r.trunk.expect("INVITE")
		m := wantType(t, inv, isup.IAM)
		if n := number(t, m, isup.CalledPartyNumber); n.Digits != "2025551234" || n.Nature != isup.NatureNational || !n.Flag {
			t.Errorf("called number %+v", n)
		}
		if n := number(t, m, isup.CallingPartyNumber); n.Digits != "2025550001" || n.Screening != isup.NetworkProvided || n.Presentation != 0 {
			t.Errorf("calling number %+v", n)
		}
		if b, _ := m.Get(isup.TransmissionMediumRequirement); !bytes.Equal(b, []byte{3}) {
			t.Errorf("TMR %v", b)
		}
		if _, ok := m.Get(isup.GenericNumber); ok {
			t.Error("a generic number equal to the calling number")
		}
		if inv.RequestURI != "sip:+12025551234@10.0.0.20:5060;user=phone" || !strings.Contains(inv.Get("To"), "<sip:+12025551234@10.0.0.20:5060;user=phone>") {
			t.Errorf("%s, To %s", inv.RequestURI, inv.Get("To"))
		}
		all := string(inv.Bytes())
		for _, w := range []string{"10.0.0.1:", "10.0.0.10", "10.0.0.30", "call1", "P-Charging", "P-Access", "X-Own"} {
			if strings.Contains(all, w) {
				t.Errorf("%q crossed:\n%s", w, all)
			}
		}
		if !strings.Contains(all, "Content-Type: application/ISUP;version=itu-t92+\r\nContent-Disposition: signal;handling=required") ||
			!hasOption(inv, "Supported", "100rel") || inv.Get("P-Early-Media") != "supported" {
			t.Errorf("INVITE:\n%q", all)
		}

		// The trunk rings with a tone in the media.
		h, b := sipI(t, isup.ITU, sdpOut, acm(isup.SubscriberFree, true))
		r.trunk.reply(outAddr, inv, 180, h+"\nRequire: 100rel\nRSeq: 5", b)
		p := r.bgcf.expect("180 INVITE")
		if p.Get("P-Early-Media") != "sendonly" || p.Get("Content-Type") != "application/sdp" || !strings.Contains(string(p.Body), "10.9.9.9") ||
			p.Get("P-Charging-Vector") != "icid-value=abc;orig-ioi=home.example;term-ioi=ims.example" {
			t.Errorf("180:\n%s", p.Bytes())
		}
		tag := tagOf(p.Get("To"))
		send(r.bgcf, inAddr, requestN("PRACK", "sip:10.0.0.1:5060", "10.0.0.30:5060", sipCallerH, 2, tag, "RAck: "+p.Get("RSeq")+" 1 INVITE\n", ""))
		r.trunk.reply(outAddr, r.trunk.expect("PRACK"), 200, "", "")
		r.bgcf.expect("200 PRACK")

		anm := &isup.Message{Type: isup.ANM}
		n, _ := isup.Number{Nature: isup.NatureNational, Plan: isup.PlanE164, Digits: "2025559999", Screening: isup.NetworkProvided}.Encode()
		anm.Add(isup.ConnectedNumber, n)
		h, b = sipI(t, isup.ITU, "", anm)
		r.trunk.reply(outAddr, inv, 200, h, b)
		ok := r.bgcf.expect("200 INVITE")
		if ok.Get("P-Asserted-Identity") != "<tel:+12025559999>" || len(ok.Body) != 0 {
			t.Errorf("200:\n%s", ok.Bytes())
		}
		send(r.bgcf, inAddr, requestN("ACK", "sip:10.0.0.1:5060", "10.0.0.30:5060", sipCallerH, 1, tag, "", ""))
		r.trunk.expect("ACK")
		if c := r.x.Calls(); len(c) != 1 || c[0].Trunk != "itu" || c[0].FromTrunk {
			t.Errorf("calls %+v", c)
		}
		send(r.bgcf, inAddr, requestN("BYE", "sip:10.0.0.1:5060", "10.0.0.30:5060", sipCallerH, 3, tag, "", ""))
		r.bgcf.expect("200 BYE")
		bye := r.trunk.expect("BYE")
		if causeIn(t, bye) != 16 || !strings.HasPrefix(bye.Get("Reason"), "Q.850;cause=16") {
			t.Errorf("BYE:\n%s", bye.Bytes())
		}
		r.trunk.reply(outAddr, bye, 200, "", "")
		if got := r.rtp.took(); got != "offer answer delete" {
			t.Errorf("rtpengine: %s", got)
		}
		if s := r.x.TrunkStats("itu"); s.Out != 1 || s.Answered != 1 || s.Active != 0 {
			t.Errorf("%+v", s)
		}
	})
}

func TestToTrunkRefused(t *testing.T) {
	for _, c := range []struct {
		name, reason string
		code, cause  int
		want         int
	}{
		{"busy", "", 500, 17, 486},
		{"unallocated", "", 480, 1, 404},
		{"Reason before REL", `Q.850;cause=34`, 500, 17, 503},
		{"no ISUP", "", 404, 0, 404},
		{"no cause known", "", 499, 0, 499},
	} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := newRig(t, settings())
				defer r.e.Close()
				send(r.bgcf, inAddr, requestN("INVITE", "tel:+12025551234", "10.0.0.30:5060", sipCallerH, 1, "", fromIMS, sdpIn))
				inv := r.trunk.expect("INVITE")
				extra, body := "", ""
				if c.cause != 0 {
					extra, body = sipI(t, isup.ITU, "", rel(uint8(c.cause)))
				}
				if c.reason != "" {
					extra += "\nReason: " + c.reason
				}
				r.trunk.reply(outAddr, inv, c.code, extra, body)
				r.trunk.expect("ACK")
				got := r.bgcf.expect(fmt.Sprintf("%d INVITE", c.want))
				if len(got.Body) != 0 || c.name == "busy" && got.Get("Reason") != `Q.850;cause=17;text="User busy"` {
					t.Errorf("%s", got.Bytes())
				}
			})
		})
	}
}

func TestToTrunkEnds(t *testing.T) {
	start := func(t *testing.T) (*rig, *sip.Message) {
		r := newRig(t, settings())
		send(r.bgcf, inAddr, requestN("INVITE", "tel:+12025551234", "10.0.0.30:5060", sipCallerH, 1, "", fromIMS, sdpIn))
		inv := r.trunk.expect("INVITE")
		h, b := sipI(t, isup.ITU, "", acm(isup.SubscriberFree, false))
		r.trunk.reply(outAddr, inv, 180, h, b)
		r.bgcf.expect("180 INVITE")
		return r, inv
	}
	synctest.Test(t, func(t *testing.T) {
		r, _ := start(t)
		defer r.e.Close()
		time.Sleep(3 * time.Minute) // T9
		got := r.bgcf.expect("480 INVITE")
		if !strings.HasPrefix(got.Get("Reason"), "Q.850;cause=19") {
			t.Errorf("%s", got.Bytes())
		}
		if c := r.trunk.expect("CANCEL"); !strings.HasPrefix(c.Get("Reason"), "Q.850;cause=19") || len(c.Body) != 0 {
			t.Errorf("%s", c.Bytes())
		}
	})
	synctest.Test(t, func(t *testing.T) { // the release through the API
		r, _ := start(t)
		defer r.e.Close()
		if err := r.x.Release(r.x.Calls()[0].ID, "test"); err != nil {
			t.Fatal(err)
		}
		r.bgcf.expect("480 INVITE")
		if c := r.trunk.expect("CANCEL"); !strings.HasPrefix(c.Get("Reason"), "Q.850;cause=31") {
			t.Errorf("%s", c.Bytes())
		}
		if err := r.x.Release("none", ""); err != ErrNoCall {
			t.Error(err)
		}
	})
}

func TestRefusedHere(t *testing.T) {
	video := strings.Replace(sdpIn, "m=audio", "m=video", 1)
	for _, c := range []struct {
		name, method, ruri, via, body string
		want                          string
	}{
		{"stranger", "INVITE", "tel:+12025551234", "10.0.0.40:5060", sdpIn, "403 INVITE"},
		{"local number", "INVITE", "sip:911@ims.example", "10.0.0.30:5060", sdpIn, "480 INVITE"},
		{"no offer", "INVITE", "tel:+12025551234", "10.0.0.30:5060", "", "488 INVITE"},
		{"video only", "INVITE", "tel:+12025551234", "10.0.0.30:5060", video, "488 INVITE"},
		{"MESSAGE", "MESSAGE", "tel:+12025551234", "10.0.0.30:5060", "", "405 MESSAGE"},
		{"OPTIONS", "OPTIONS", "sip:mgcf.ims.example", "10.0.0.30:5060", "", "200 OPTIONS"},
	} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := newRig(t, settings())
				defer r.e.Close()
				u := r.bgcf
				if c.via != "10.0.0.30:5060" {
					u = r.icscf1
				}
				send(u, inAddr, requestN(c.method, c.ruri, c.via, sipCallerH, 1, "", "", c.body))
				got := u.expect(c.want)
				if c.name == "MESSAGE" && got.Get("Allow") == "" {
					t.Error("405 without Allow")
				}
				r.trunk.none()
			})
		})
	}
}

func TestPrefixAndANSI(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		set := settings()
		set.Trunks[1].HopFactor = 4
		r := newRig(t, set)
		defer r.e.Close()
		send(r.bgcf, inAddr, requestN("INVITE", "tel:+15551234567", "10.0.0.30:5060", sipCallerH, 1, "", "Privacy: id\n"+fromIMS, sdpIn))
		inv := r.us.expect("INVITE")
		m, _ := carried(t, inv, isup.ANSI)
		if _, ok := m.Get(isup.UserServiceInformation); !ok {
			t.Errorf("%+v", m)
		}
		if b, _ := m.Get(isup.HopCounter); !bytes.Equal(b, []byte{14}) { // 59/4
			t.Errorf("hop counter %v", b)
		}
		if n := number(t, m, isup.CallingPartyNumber); n.Presentation != isup.PresentationRestricted {
			t.Errorf("%+v", n)
		}
		if !strings.HasPrefix(inv.Get("From"), "<"+unavailableURI+">") || inv.Get("Privacy") != "id" {
			t.Errorf("From %s, Privacy %s", inv.Get("From"), inv.Get("Privacy"))
		}
	})
}

func trunkIAM(t *testing.T, called, calling isup.Number) *isup.Message {
	t.Helper()
	m := &isup.Message{Type: isup.IAM}
	m.Add(isup.NatureOfConnectionIndicators, isup.Connection{}.Encode())
	m.Add(isup.ForwardCallIndicators, isup.ForwardCall{}.Encode())
	m.Add(isup.CallingPartysCategory, []byte{isup.CategoryPayphone})
	m.Add(isup.TransmissionMediumRequirement, []byte{3})
	b, err := called.Encode()
	if err != nil {
		t.Fatal(err)
	}
	m.Add(isup.CalledPartyNumber, b)
	if b, err = calling.Encode(); err != nil {
		t.Fatal(err)
	}
	m.Add(isup.CallingPartyNumber, b)
	return m
}

const trunkFrom = "From: <sip:5550001@10.0.0.20>;tag=caller1\n"

func (r *rig) fromTrunk(t *testing.T, ruri, extra string) *sip.Message {
	t.Helper()
	nat := func(d string) isup.Number {
		return isup.Number{Nature: isup.NatureNational, Plan: isup.PlanE164, Digits: d, Screening: isup.NetworkProvided}
	}
	h, b := sipI(t, isup.ITU, sdpOut, trunkIAM(t, nat("2025551234"), nat("2025550001")))
	send(r.trunk, outAddr, requestN("INVITE", ruri, "10.0.0.20:5060", trunkFrom, 1, "", extra+h+"\n", b))
	return r.icscf1.expect("INVITE")
}

func TestFromTrunk(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, settings())
		defer r.e.Close()
		// The Request-URI is as dialled: the IAM has the nature of address.
		inv := r.fromTrunk(t, "sip:2025551234@10.0.0.2", "Supported: 100rel\nX-Theirs: 1\n")
		if inv.RequestURI != "tel:+12025551234" || !strings.HasPrefix(inv.Get("To"), "<tel:+12025551234>") ||
			inv.Get("P-Asserted-Identity") != "<tel:+12025550001;cpc=payphone>" || !strings.HasPrefix(inv.Get("From"), "<tel:+12025550001>;tag=") ||
			inv.Get("P-Asserted-Service") == "" || inv.Get("Content-Type") != "application/sdp" || inv.Get("X-Theirs") != "" ||
			!strings.HasSuffix(inv.Get("P-Charging-Vector"), ";orig-ioi=ims.example") || !hasOption(inv, "Supported", "100rel") {
			t.Errorf("INVITE into the IMS:\n%s", inv.Bytes())
		}
		// 183 for the bearer: no ISUP message for it, sent for its answer.
		r.icscf1.reply(inAddr, inv, 183, "Require: 100rel\nRSeq: 1", sdpIn)
		p := r.trunk.expect("183 INVITE")
		if m, d := carried(t, p, isup.ITU); m != nil || !strings.Contains(d, "10.9.9.9") {
			t.Errorf("183: %+v\n%s", m, p.Bytes())
		}
		tag := tagOf(p.Get("To"))
		send(r.trunk, outAddr, requestN("PRACK", "sip:10.0.0.2:5060", "10.0.0.20:5060", trunkFrom, 2, tag, "RAck: "+p.Get("RSeq")+" 1 INVITE\n", ""))
		r.icscf1.reply(inAddr, r.icscf1.expect("PRACK"), 200, "", "")
		r.trunk.expect("200 PRACK")
		r.icscf1.reply(inAddr, inv, 180, "", "")
		m := wantType(t, r.trunk.expect("180 INVITE"), isup.ACM)
		if b, _ := m.Get(isup.BackwardCallIndicators); !bytes.Equal(b, backward(isup.SubscriberFree)) {
			t.Errorf("ACM indicators %x", b)
		}
		time.Sleep(5 * time.Second) // past Ti/w2: the ACM is out already
		r.trunk.none()
		r.icscf1.reply(inAddr, inv, 200, "", "")
		ok := r.trunk.expect("200 INVITE")
		wantType(t, ok, isup.ANM)
		send(r.trunk, outAddr, requestN("ACK", "sip:10.0.0.2:5060", "10.0.0.20:5060", trunkFrom, 1, tag, "", ""))
		r.icscf1.expect("ACK")
		// ISUP in INFO ends here.
		h, b := sipI(t, isup.ITU, "", &isup.Message{Type: isup.SUS, Params: []isup.Param{{Code: isup.SuspendResumeIndicators, Value: []byte{1}}}})
		send(r.trunk, outAddr, requestN("INFO", "sip:10.0.0.2:5060", "10.0.0.20:5060", trunkFrom, 3, tag, h+"\n", b))
		r.trunk.expect("200 INFO")
		r.icscf1.none()
		h, b = sipI(t, isup.ITU, "", rel(16))
		send(r.trunk, outAddr, requestN("BYE", "sip:10.0.0.2:5060", "10.0.0.20:5060", trunkFrom, 4, tag, h+"\n", b))
		wantType(t, r.trunk.expect("200 BYE"), isup.RLC)
		bye := r.icscf1.expect("BYE")
		if len(bye.Body) != 0 || !strings.HasPrefix(bye.Get("Reason"), "Q.850;cause=16") {
			t.Errorf("BYE:\n%s", bye.Bytes())
		}
		r.icscf1.reply(inAddr, bye, 200, "", "")
	})
}

func TestFromTrunkAnswers(t *testing.T) {
	// No 180 before the answer: CON.
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, settings())
		defer r.e.Close()
		inv := r.fromTrunk(t, "sip:+12025551234@10.0.0.2", "")
		r.icscf1.reply(inAddr, inv, 200, "", sdpIn)
		ok := r.trunk.expect("200 INVITE")
		wantType(t, ok, isup.CON)
		if _, d := carried(t, ok, isup.ITU); !strings.Contains(d, "m=audio") {
			t.Errorf("no answer in\n%s", ok.Bytes())
		}
	})
	// Silence: an early ACM after Ti/w2, then CPG for the ringing.
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, settings())
		defer r.e.Close()
		inv := r.fromTrunk(t, "sip:+12025551234@10.0.0.2", "")
		r.icscf1.reply(inAddr, inv, 100, "", "")
		time.Sleep(4 * time.Second)
		wantType(t, r.trunk.expect("183 INVITE"), isup.ACM)
		// A 183 that says nothing and need not arrive is not sent; its
		// description goes with the next response.
		r.icscf1.reply(inAddr, inv, 183, "", sdpIn)
		r.trunk.none()
		r.icscf1.reply(inAddr, inv, 180, "", "")
		p := r.trunk.expect("180 INVITE")
		wantType(t, p, isup.CPG)
		if _, d := carried(t, p, isup.ITU); d == "" {
			t.Errorf("the answer is lost:\n%s", p.Bytes())
		}
		r.icscf1.reply(inAddr, inv, 183, "P-Early-Media: sendonly", "")
		m := wantType(t, r.trunk.expect("183 INVITE"), isup.CPG)
		if e, _ := m.Get(isup.EventInformation); !bytes.Equal(e, []byte{isup.EventInBand}) {
			t.Errorf("event %v", e)
		}
	})
	// Refusals: status and cause by the tables.
	for code, want := range map[int][2]int{486: {486, 17}, 404: {404, 1}, 302: {480, 127}, 415: {500, 127}, 603: {403, 21}} {
		synctest.Test(t, func(t *testing.T) {
			r := newRig(t, settings())
			defer r.e.Close()
			inv := r.fromTrunk(t, "sip:+12025551234@10.0.0.2", "")
			r.icscf1.reply(inAddr, inv, code, "", "")
			r.icscf1.expect("ACK")
			got := r.trunk.expect(fmt.Sprintf("%d INVITE", want[0]))
			if c := causeIn(t, got); int(c) != want[1] {
				t.Errorf("%d: cause %d, want %d", code, c, want[1])
			}
		})
	}
}

func TestFromTrunkForksAndFailover(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, settings())
		defer r.e.Close()
		r.fromTrunk(t, "sip:+12025551234@10.0.0.2", "")
		time.Sleep(2 * time.Second) // icscf1 is silent
		inv := r.i2.expect("INVITE")
		r.i2.fork = "phone1"
		r.i2.reply(inAddr, inv, 180, "", sdpIn)
		p1 := r.trunk.expect("180 INVITE")
		r.i2.fork = "phone2"
		r.i2.reply(inAddr, inv, 180, "", sdpIn)
		p2 := r.trunk.expect("180 INVITE")
		_, d1 := carried(t, p1, isup.ITU)
		_, d2 := carried(t, p2, isup.ITU)
		if p1.Get("To") != p2.Get("To") || d1 == "" || d2 != "" {
			t.Errorf("two forks:\n%s\n%s", p1.Bytes(), p2.Bytes())
		}
		r.i2.reply(inAddr, inv, 200, "", sdpIn)
		ok := r.trunk.expect("200 INVITE")
		if _, d := carried(t, ok, isup.ITU); d == "" {
			t.Errorf("no description in the 200, though none was certain:\n%s", ok.Bytes())
		}
		if s := r.x.PoolStats(settings().ICSCF[0]); s.Failed != 1 {
			t.Errorf("%+v", s)
		}
	})
}

func TestFromTrunkRefusedHere(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, settings())
		defer r.e.Close()
		un := isup.Number{Nature: isup.NatureUnknown, Plan: isup.PlanE164, Digits: "5551234"}
		h, b := sipI(t, isup.ITU, sdpOut, trunkIAM(t, un, un))
		send(r.trunk, outAddr, requestN("INVITE", "sip:5551234@10.0.0.2", "10.0.0.20:5060", trunkFrom, 1, "", h+"\n", b))
		if c := causeIn(t, r.trunk.expect("484 INVITE")); c != 28 {
			t.Errorf("cause %d", c)
		}
		r.icscf1.none()
		if s := r.x.TrunkStats("itu"); s.Refused != 1 || s.LastRefusal == "" {
			t.Errorf("%+v", s)
		}
	})
}

// A phone that asks to wait for its bearer, and a trunk that cannot.
const qosOffer = "v=0\r\no=- 1 1 IN IP4 10.0.0.10\r\ns=-\r\nc=IN IP4 10.0.0.10\r\nt=0 0\r\nm=audio 4000 RTP/AVP 98 0 101\r\n" +
	"a=rtpmap:98 AMR-WB/16000\r\na=rtpmap:0 PCMU/8000\r\na=rtpmap:101 telephone-event/8000\r\n" +
	"a=curr:qos local none\r\na=curr:qos remote none\r\na=des:qos mandatory local sendrecv\r\na=des:qos optional remote sendrecv\r\n"

func TestWait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		set := settings()
		set.Trunks[0].Wait, set.Codecs = true, []string{"PCMU"}
		r := newRig(t, set)
		defer r.e.Close()
		send(r.bgcf, inAddr, requestN("INVITE", "tel:+12025551234", "10.0.0.30:5060", sipCallerH, 1, "", fromIMS, qosOffer))
		p := r.bgcf.expect("183 INVITE")
		r.trunk.none() // nothing rings yet
		body := string(p.Body)
		for _, w := range []string{"c=IN IP4 10.9.9.9", "RTP/AVP 0 101", "a=curr:qos local sendrecv", "a=curr:qos remote none", "a=conf:qos remote sendrecv"} {
			if !strings.Contains(body, w) {
				t.Errorf("%q is missing in\n%s", w, body)
			}
		}
		if !hasOption(p, "Require", "precondition") || !hasOption(p, "Require", "100rel") || p.Get("P-Early-Media") != "" {
			t.Errorf("183:\n%s", p.Bytes())
		}
		tag := tagOf(p.Get("To"))
		send(r.bgcf, inAddr, requestN("PRACK", "sip:10.0.0.1:5060", "10.0.0.30:5060", sipCallerH, 2, tag, "RAck: 1 1 INVITE\n", ""))
		r.bgcf.expect("200 PRACK")
		r.trunk.none()
		met := strings.Replace(qosOffer, "a=curr:qos local none", "a=curr:qos local sendrecv", 1)
		send(r.bgcf, inAddr, requestN("UPDATE", "sip:10.0.0.1:5060", "10.0.0.30:5060", sipCallerH, 3, tag, "", met))
		u := r.bgcf.expect("200 UPDATE")
		if b := string(u.Body); !strings.Contains(b, "a=curr:qos remote sendrecv") || !strings.Contains(b, "o=- 1 2 ") || strings.Contains(b, "a=conf:") {
			t.Errorf("200 to the UPDATE:\n%s", b)
		}
		inv := r.trunk.expect("INVITE")
		_, d := carried(t, inv, isup.ITU)
		if strings.Contains(d, "qos") || strings.Contains(d, "AMR") || !strings.Contains(d, "RTP/AVP 0 101") || hasOption(inv, "Supported", "precondition") {
			t.Errorf("INVITE to the trunk:\n%s", inv.Bytes())
		}
		// The trunk's answer goes to rtpengine, not to the phone, which has
		// one. (The fake rtpengine keeps ports as sent: same port here.)
		h, b := sipI(t, isup.ITU, strings.Replace(sdpOut, "6000", "9", 1), acm(isup.SubscriberFree, true))
		r.trunk.reply(outAddr, inv, 180, h, b)
		p = r.bgcf.expect("180 INVITE")
		if len(p.Body) != 0 || p.Get("P-Early-Media") != "sendonly" || tagOf(p.Get("To")) != tag {
			t.Errorf("180:\n%s", p.Bytes())
		}
		r.trunk.reply(outAddr, inv, 200, "", "")
		if ok := r.bgcf.expect("200 INVITE"); len(ok.Body) != 0 {
			t.Errorf("200:\n%s", ok.Bytes())
		}
		send(r.bgcf, inAddr, requestN("ACK", "sip:10.0.0.1:5060", "10.0.0.30:5060", sipCallerH, 1, tag, "", ""))
		r.trunk.expect("ACK")
		if got := r.rtp.took(); got != "offer answer offer answer offer answer" {
			t.Errorf("rtpengine: %s", got)
		}
	})
}

// rtpengine gives the phone another port for the trunk's answer: the phone
// would not know, so the call ends with an error rather than without sound.
func TestWaitPortChanged(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		set := settings()
		set.Trunks[0].Wait = true
		r := newRig(t, set)
		defer r.e.Close()
		met := strings.Replace(qosOffer, "a=curr:qos local none", "a=curr:qos local sendrecv", 1)
		send(r.bgcf, inAddr, requestN("INVITE", "tel:+12025551234", "10.0.0.30:5060", sipCallerH, 1, "", "Require: precondition\n"+fromIMS, met))
		tag := tagOf(r.bgcf.expect("183 INVITE").Get("To"))
		send(r.bgcf, inAddr, requestN("PRACK", "sip:10.0.0.1:5060", "10.0.0.30:5060", sipCallerH, 2, tag, "RAck: 1 1 INVITE\n", ""))
		r.bgcf.expect("200 PRACK")
		h, b := sipI(t, isup.ITU, strings.Replace(sdpOut, "PCMU/8000", "AMR-WB/16000", 1), acm(isup.SubscriberFree, true))
		r.trunk.reply(outAddr, r.trunk.expect("INVITE"), 180, h, b)
		r.bgcf.expect("180 INVITE")
		r.bgcf.expect("480 INVITE")
		r.trunk.expect("CANCEL")
	})
}

func TestNumbers(t *testing.T) {
	for in, want := range map[string]string{
		"tel:+1-202-555.0001;cpc=test": "12025550001", "sip:+12025550001;npdi@h;user=phone": "12025550001",
		"sip:+12025550001@h": "12025550001", "tel:911": "", "sip:alice@h": "", "tel:+1234567890123456": "", "tel:+": "", "tel:+12a": "",
	} {
		if got := global(in); got != want {
			t.Errorf("global(%q) = %q, want %q", in, got, want)
		}
	}
	for _, c := range []struct {
		digits string
		nature uint8
		out    string
	}{{"12025550001", isup.NatureNational, "2025550001"}, {"442071234567", isup.NatureInternational, "442071234567"}} {
		n := isupNumber(c.digits, "1")
		if n.Nature != c.nature || n.Digits != c.out || globalDigits(n, "1") != c.digits {
			t.Errorf("%s: %+v, back %s", c.digits, n, globalDigits(n, "1"))
		}
	}
	if got := globalDigits(isup.Number{Nature: isup.NatureInternational, Digits: "442071234567F"}, "1"); got != "442071234567" {
		t.Errorf("with ST: %s", got)
	}
}

// The example file, and any named in LABCFG, has good settings.
func TestExampleConfig(t *testing.T) {
	for _, p := range []string{"../../config/mgcf.example.yaml", os.Getenv("LABCFG")} {
		if p == "" {
			continue
		}
		m := config.NewManager(config.ManagerOptions{Path: p, New: func() config.File { return &Config{} }, Restart: RestartPaths})
		f, err := m.Load()
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		if set, err := f.(*Config).Settings(); err != nil || len(set.Trunks) == 0 {
			t.Errorf("%s: %v", p, err)
		}
	}
}

func TestValidate(t *testing.T) {
	for want, f := range map[string]func(*Settings){
		"ims.ioi":              func(s *Settings) { s.IOI = "" },
		"country_code":         func(s *Settings) { s.CountryCode = "+1" },
		"address_complete":     func(s *Settings) { s.AddressComplete = time.Second },
		"wait needs rtpengine": func(s *Settings) { s.Media, s.Trunks[0].Wait = false, true },
		"is also of trunk":     func(s *Settings) { s.Trunks[1].Prefixes = []string{""} },
		"is also of trunks":    func(s *Settings) { s.Trunks[1].Addresses = s.Trunks[0].Addresses },
	} {
		s := settings()
		f(&s)
		if err := s.Validate(); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", want, err)
		}
	}
	if err := settings().Validate(); err != nil {
		t.Error(err)
	}
}

// Whatever a trunk sends, nothing panics and no bad message leaves us.
func FuzzCalls(f *testing.F) {
	f.Add("sip:+12025551234@10.0.0.2", "application/sdp", []byte(sdpOut), 180)
	f.Add("sip:2@10.0.0.2", "multipart/mixed;boundary=x", []byte("--x\r\nContent-Type: application/ISUP\r\n\r\n\x01\x00\r\n--x--\r\n"), 183)
	f.Add("tel:+1", "application/ISUP;version=itu-t92+", []byte{0x0C, 2, 0, 2, 0x80, 0x91}, 500)
	set := settings()
	f.Fuzz(func(t *testing.T, ruri, ct string, body []byte, code int) {
		m := &sip.Message{Method: "INVITE", RequestURI: ruri, Body: body}
		m.Add("Content-Type", ct)
		b, err := split(m)
		if err != nil {
			return
		}
		offered(b.sdp)
		for _, v := range []isup.Variant{isup.ITU, isup.ANSI} {
			var msg *isup.Message
			if b.isup != nil {
				msg, _ = isup.Decode(v, b.isup)
			}
			c := isupCaller(sipCaller(m), msg, "1")
			heardInBand(msg)
			cause, _ := released(m, msg)
			if s := statusOf(cause); s < 400 || s > 699 {
				t.Errorf("status %d for cause %d", s, cause.Value)
			}
			if n := global(ruri); n != "" {
				x, err := iam(n, c, &set, &Trunk{Variant: v, HopFactor: 1}, code)
				if err == nil {
					_, err = isup.Encode(v, x)
				}
				if err != nil {
					t.Errorf("IAM for %q, %+v: %v", n, c, err)
				}
			}
		}
		if c := causeOf(code); c > 127 {
			t.Errorf("cause %d", c)
		}
		if b.sdp != nil {
			if list, code, _ := offered(b.sdp); code == 0 {
				at := audio(list)
				if codec, ok := choose(list[at], nil); ok {
					if mine, err := only(b.sdp, at, codec); err == nil {
						confirm(stand(mine, at, netip.MustParseAddr("10.0.0.20")), at, list[at], 1)
					}
				}
			}
		}
	})
}
