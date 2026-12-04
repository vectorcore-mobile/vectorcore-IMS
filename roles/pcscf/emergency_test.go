package pcscf

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"vectorcore-ims/internal/sip"
)

var (
	ecscf1 = netip.MustParseAddrPort("198.18.25.70:5060")
	ecscf2 = netip.MustParseAddrPort("198.18.25.71:5060")
)

// emergencyOn turns emergency calls on, with two E-CSCFs.
func emergencyOn(s *Settings) {
	s.Core = append(s.Core, ecscf1.Addr(), ecscf2.Addr())
	s.Emergency.Enabled = true
	s.Emergency.ECSCF = []string{"sip:198.18.25.70:5060;lr", "sip:198.18.25.71:5060;lr"}
	s.Emergency.ResourcePriority = "esnet.1"
}

// sosCall sends an INVITE from the registered phone to ruri.
func sosCall(r *rig, ruri string, extra ...string) []sent {
	inv := request("INVITE", phone.String(), append([]string{"Route", "<" + scscf + ">", "Contact", "<sip:198.18.3.50>"}, extra...)...)
	inv.RequestURI = ruri
	return r.in(phone, "udp", inv)
}

func TestEmergencyMatch(t *testing.T) {
	e := Emergency{Numbers: map[string]string{"911": "urn:service:sos", "112": "urn:service:sos"},
		URNs: []string{"urn:service:sos", "urn:service:sos.police"}}
	for _, c := range []struct {
		ruri  string
		strip bool
		want  string
	}{
		{"tel:911;phone-context=" + home, false, "urn:service:sos"},
		{"tel:9-1-1", false, "urn:service:sos"},
		{"sip:112@" + home + ";user=phone", false, "urn:service:sos"},
		{"sip:112;phone-context=x@" + home + ";user=phone", false, "urn:service:sos"},
		{"URN:Service:SOS.Police", false, "urn:service:sos.police"},
		{"urn:service:sos.police.city", false, ""},
		{"urn:service:sos.police.city", true, "urn:service:sos.police"},
		{"urn:service:sos.fire", true, "urn:service:sos"},
		{"urn:service:counselling", true, ""},
		{"tel:+112", false, ""},
		{"tel:9110", false, ""},
		{"sip:alice@" + home, false, ""},
		{"not a uri", false, ""},
	} {
		got, ok := e.match(c.ruri, c.strip)
		if got != c.want || ok != (c.want != "") {
			t.Errorf("%s (strip %v): %q %v, want %q", c.ruri, c.strip, got, ok, c.want)
		}
	}
}

// TS 24.229 §5.2.10.4 — a number becomes a service URN, the Route list names
// only the E-CSCF, and the rest of 1B) to 3) is done.
func TestEmergencyToECSCF(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, emergencyOn)
		r.register()
		out := sosCall(r, "tel:911;phone-context="+home, "Resource-Priority", "esnet.4, wps.3", "P-Preferred-Identity", "<sip:+15550001111@"+home+">")
		inv := r.to(out, ecscf1)
		if inv == nil {
			t.Fatal("nothing sent to the E-CSCF")
		}
		if inv.RequestURI != "urn:service:sos" || inv.Get("Route") != "<sip:198.18.25.70:5060;lr>" {
			t.Errorf("Request-URI %s, Route %s", inv.RequestURI, inv.Get("Route"))
		}
		if v := inv.Get("P-Charging-Vector"); !strings.HasPrefix(v, "icid-value=") || strings.Contains(v, "orig-ioi") {
			t.Errorf("P-Charging-Vector %s", v)
		}
		if rp, _ := inv.List("Resource-Priority"); strings.Join(rp, ",") != "wps.3,esnet.1" {
			t.Errorf("Resource-Priority %v", rp)
		}
		pai, _ := inv.List("P-Asserted-Identity")
		if len(pai) != 2 || strings.HasPrefix(uri(pai[0]), "tel:") == strings.HasPrefix(uri(pai[1]), "tel:") {
			t.Errorf("P-Asserted-Identity %v", pai)
		}
		// The call is answered; a request in the call gets Resource-Priority too.
		ok := answer(inv, 200, "Contact", "<sip:198.18.25.70:5060>")
		ok.Prepend("Record-Route", "<sip:e@198.18.25.70;lr>")
		got := r.to(r.in(ecscf1, "udp", ok), phone)
		rr, _ := got.List("Record-Route")
		bye := request("BYE", phone.String(), "Route", strings.Join(reverse(rr), ","), "To", got.Get("To"), "From", inv.Get("From"),
			"Call-ID", inv.Get("Call-ID"), "CSeq", "2 BYE")
		b := r.to(r.in(phone, "udp", bye), ecscf1)
		if b == nil || b.Get("Resource-Priority") != "esnet.1" || strings.Contains(b.Get("P-Charging-Vector"), "orig-ioi") {
			t.Fatalf("BYE: %v", b)
		}
	})
}

func uri(v string) string {
	a, _ := sip.ParseNameAddr(v)
	return a.URI
}

func reverse(l []string) (out []string) {
	for i := len(l) - 1; i >= 0; i-- {
		out = append(out, l[i])
	}
	return
}

// §5.2.10.4 — a 480 from one E-CSCF: the next one, with its own Route. A
// failure from the last one, for a phone that dialled a number, is the 380 of
// §5.2.10.5.
func TestEmergencyFailover(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, emergencyOn)
		r.register()
		first := r.to(sosCall(r, "tel:911"), ecscf1)
		second := r.to(r.in(ecscf1, "udp", answer(first, 480)), ecscf2)
		if second == nil || second.Get("Route") != "<sip:198.18.25.71:5060;lr>" {
			t.Fatalf("second E-CSCF: %v", second)
		}
		got := r.to(r.in(ecscf2, "udp", answer(second, 500)), phone)
		if got == nil || got.StatusCode != 380 || got.Get("Content-Type") != contentType3GPP ||
			!strings.Contains(string(got.Body), "<type>emergency</type><reason>no emergency calls here</reason>") ||
			got.Get("P-Asserted-Identity") != "<"+r.p.pathURI(r.p.store.source(at(phone)).token)+">" {
			t.Fatalf("answer: %v", got)
		}
	})
}

// §5.2.10.4 — a phone that sent a service URN gets the E-CSCF's answer.
func TestEmergencyURNKeepsAnswer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, emergencyOn)
		r.register()
		inv := r.to(sosCall(r, "urn:service:sos.police"), ecscf1)
		if inv.RequestURI != "urn:service:sos.police" {
			t.Error(inv.RequestURI)
		}
		if got := r.to(r.in(ecscf1, "udp", answer(inv, 486)), phone); got.StatusCode != 486 {
			t.Errorf("%d", got.StatusCode)
		}
	})
}

// §5.2.10.4 — no answer from any E-CSCF ends in the 380.
func TestEmergencyNoAnswer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, emergencyOn)
		r.register()
		sosCall(r, "urn:service:sos")
		time.Sleep(3 * time.Minute)
		synctest.Wait()
		tried := map[netip.AddrPort]bool{}
		var final *sip.Message
		for _, s := range r.take() {
			if s.m.Method == "INVITE" {
				tried[s.d.Addr] = true
			}
			if s.m.StatusCode >= 200 && s.d.Addr == phone {
				final = s.m
			}
		}
		if !tried[ecscf1] || !tried[ecscf2] || final == nil || final.StatusCode != 380 {
			t.Fatalf("tried %v, answer %v", tried, final)
		}
	})
}

// §5.2.10.5 — with emergency calls off, the phone gets a 380 and nothing goes on.
func TestEmergencyOff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, func(s *Settings) { s.Emergency.Action, s.Emergency.Contact = actionEmergency, true })
		r.register()
		out := sosCall(r, "sip:911@"+home+";user=phone")
		for _, s := range out {
			if s.m.IsRequest() && s.m.Method == "INVITE" {
				t.Error("INVITE sent on")
			}
		}
		got := r.to(out, phone)
		if got == nil || got.StatusCode != 380 || got.Get("Contact") != "<urn:service:sos>" ||
			!strings.Contains(string(got.Body), "</reason><action>emergency-registration</action></alternative-service>") {
			t.Fatalf("%v", got)
		}
	})
}

// A number that is not an emergency number goes the usual way.
func TestEmergencyOtherNumber(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, emergencyOn)
		r.register()
		if inv := r.to(sosCall(r, "tel:9110"), sAddr); inv == nil || inv.Get("Resource-Priority") != "" {
			t.Fatal("not sent to the S-CSCF as usual")
		}
	})
}

// §5.2.10.3 — after an emergency registration, only emergency requests; an
// unknown sos URN loses its last label.
func TestEmergencyRegistrationOnly(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, emergencyOn)
		r.register()
		reg := r.p.store.source(at(phone))
		r.p.store.mu.Lock()
		reg.contact.Params = append(reg.contact.Params, sip.Param{Name: "sos"})
		r.p.store.mu.Unlock()
		if got := r.to(sosCall(r, "sip:b@"+home), phone); got == nil || got.StatusCode != 403 {
			t.Errorf("normal call: %v", got)
		}
		if inv := r.to(sosCall(r, "urn:service:sos.police.city"), ecscf1); inv == nil || inv.RequestURI != "urn:service:sos.police" {
			t.Errorf("emergency call: %v", inv)
		}
	})
}

// TS 29.214 A.1 — Service-URN in the AA-Request; the emergency rule for a PCRF
// that does not answer applies, not the one for other calls.
func TestEmergencyRx(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, f := rxRig(t, func(s *Settings) { emergencyOn(s); s.RxNoAnswer = rxReject }, &pcrf{code: 2001})
		msgs, _, _ := load(t, "volte-iphone-mo-remote-bye.pcap")
		inv := msgs[19].Clone()
		inv.RequestURI = "tel:911"
		sent := r.to(r.in(phone, "tcp", inv), ecscf1)
		f.err = errors.New("no peer")
		ok := withSDP(answer(sent, 200, "Contact", "<sip:198.18.25.70:5060>"), farSDP)
		if got := r.to(r.in(ecscf1, "tcp", ok), phone); got == nil || got.StatusCode != 200 {
			t.Fatalf("emergency call with no PCRF answer: %v", got)
		}
		f.mu.Lock()
		aar := f.got[len(f.got)-1]
		f.mu.Unlock()
		if a := aar.FindAVP(525, 10415); a == nil || string(a.Data) != "sos" {
			t.Errorf("Service-URN %v", a)
		}
	})
}

// §5.2.10.1 — the REGISTER of an emergency registration gets Resource-Priority.
func TestEmergencyRegisterPriority(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, emergencyOn)
		m := registerRequest("Contact", "<sip:198.18.3.50:5060;sos>")
		if got := r.to(r.in(phone, "udp", m), icscf1); got == nil || got.Get("Resource-Priority") != "esnet.1" {
			t.Fatalf("%v", got)
		}
		if got := r.to(r.in(phone, "udp", registerRequest()), icscf1); got.Get("Resource-Priority") != "" {
			t.Error("normal registration got Resource-Priority")
		}
	})
}

// The Request-URI comes from the phone: match must not fail on any of it, and a
// URN it returns is always one of ours.
func FuzzEmergencyMatch(f *testing.F) {
	e := Emergency{Numbers: map[string]string{"911": "urn:service:sos"}, URNs: []string{"urn:service:sos", "urn:service:sos.police"}}
	for _, s := range []string{"tel:911", "urn:service:sos.police.x", "sip:9-1-1@x;user=phone", "urn:service:sos.", "urn:"} {
		f.Add(s, true)
	}
	f.Fuzz(func(t *testing.T, ruri string, strip bool) {
		if urn, ok := e.match(ruri, strip); ok && urn != "urn:service:sos" && urn != "urn:service:sos.police" {
			t.Fatalf("%q gave %q", ruri, urn)
		}
	})
}
