package scscf

import (
	"context"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"testing"
	"testing/synctest"

	"vectorcore-ims/internal/resolve"
	"vectorcore-ims/internal/sip"
	"vectorcore-ims/internal/transport"
)

// invite builds an initial INVITE. route is the Route header field ("" for none).
func (r *rig) invite(ruri, route, pai string, extra ...string) *sip.Message {
	r.seq++
	s := fmt.Sprintf("INVITE %s SIP/2.0\r\nVia: SIP/2.0/UDP 198.51.100.10:5060;branch=z9hG4bKi%d\r\nMax-Forwards: 69\r\n"+
		"From: <sip:+15550100@ims.example.net>;tag=a%d\r\nTo: <%s>\r\nCall-ID: inv%d\r\nCSeq: 1 INVITE\r\n"+
		"Contact: <%s>\r\nP-Charging-Vector: icid-value=i%d;orig-ioi=pcscf;access-network-charging-info=x\r\n"+
		"P-Access-Network-Info: 3GPP-E-UTRAN-FDD;utran-cell-id-3gpp=0010100010019B01\r\n",
		ruri, r.seq, r.seq, ruri, r.seq, ue, r.seq)
	if route != "" {
		s += "Route: " + route + "\r\n"
	}
	if pai != "" {
		s += "P-Asserted-Identity: " + pai + "\r\n"
	}
	for i := 0; i+1 < len(extra); i += 2 {
		s += extra[i] + ": " + extra[i+1] + "\r\n"
	}
	m, err := sip.ParseDatagram([]byte(s + "Content-Length: 0\r\n\r\n"))
	if err != nil {
		r.t.Fatal(err)
	}
	return m
}

// deliver hands a request to the S-CSCF from src and returns what it
// forwarded and the final response it sent, if any.
func (r *rig) deliver(src netip.AddrPort, m *sip.Message) ([]sent, int) {
	r.t.Helper()
	r.l.HandleSIP(transport.Source{Network: "udp", Remote: src, Local: self}, m)
	synctest.Wait()
	fwd := r.requests()
	r.mu.Lock()
	defer r.mu.Unlock()
	code := 0
	for _, x := range r.out {
		if x.StatusCode >= 200 {
			code = x.StatusCode
		}
	}
	r.out = nil
	return fwd, code
}

// TS 24.229 §5.4.3.1, §5.4.3.2 steps 0, 1, 2, 9, 10, 11, 13.
func TestOriginating(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		sr := r.registered("c1", ue).Get("Service-Route")
		fwd, code := r.deliver(pcscf, r.invite("tel:+15550199", sr, "<sip:+15550100@ims.example.net>", "P-Served-User", "<sip:x@y>"))
		if code != 0 || len(fwd) != 1 {
			t.Fatalf("code %d, %d forwarded", code, len(fwd))
		}
		m := fwd[0].m
		pai, _ := m.List("P-Asserted-Identity")
		if fwd[0].dest.Addr != icscf || m.RequestURI != "sip:+15550199@ims.example.net" || m.Get("Route") != "<sip:198.51.100.20:5060;lr>" ||
			m.Get("Record-Route") != "<sip:scscf.ims.example.net:6060;lr;leg=orig>" || m.Get("P-Served-User") != "" ||
			strings.Contains(m.Get("P-Charging-Vector"), "orig-ioi") || !strings.Contains(m.Get("P-Charging-Vector"), "access-network-charging-info") || m.Get("P-Access-Network-Info") == "" ||
			len(pai) != 2 || pai[1] != `"A \"B\"" <tel:+15550100>` {
			t.Errorf("forwarded: %s", m.Bytes())
		}

		// Local number: refused without the quirk, translated with it.
		local := "tel:5550199;phone-context=ims.example.net"
		if _, code := r.deliver(pcscf, r.invite(local, sr, "<tel:+15550100>")); code != 404 {
			t.Errorf("local number: %d", code)
		}
		r.s.set.Routing.LocalAnalysis = []localRule{{regexp.MustCompilePOSIX(`^555[0-9]{4}$`), "+1"}}
		fwd, _ = r.deliver(pcscf, r.invite(local, sr, "<tel:+15550100>"))
		if len(fwd) != 1 || fwd[0].m.RequestURI != "sip:+15550199@ims.example.net" {
			t.Fatalf("local number analysis: %v", fwd)
		}
		// Step 9 b) — the tel URI gets its SIP form.
		if pai, _ := fwd[0].m.List("P-Asserted-Identity"); len(pai) != 2 || pai[1] != "<sip:+15550100@ims.example.net;user=phone>" {
			t.Errorf("P-Asserted-Identity: %v", pai)
		}

		// A number nothing places: refused, then sent to the default route
		// with the Request-URI unchanged and no access network details.
		if _, code := r.deliver(pcscf, r.invite("sip:+447700900123@ims.example.net;user=phone", sr, "<sip:+15550100@ims.example.net>")); code != 404 {
			t.Errorf("no route: %d", code)
		}
		r.s.set.Routing.DefaultRoute = "sip:198.51.100.40:5060"
		fwd, _ = r.deliver(pcscf, r.invite("sip:+447700900123@ims.example.net;user=phone", sr, "<sip:+15550100@ims.example.net>"))
		if len(fwd) != 1 || fwd[0].dest.Addr != netip.MustParseAddrPort("198.51.100.40:5060") ||
			fwd[0].m.RequestURI != "sip:+447700900123@ims.example.net;user=phone" || fwd[0].m.Get("Route") != "<sip:198.51.100.40:5060;lr>" ||
			fwd[0].m.Get("P-Access-Network-Info") != "" || strings.Contains(fwd[0].m.Get("P-Charging-Vector"), "access-network") {
			t.Errorf("default route: %v", fwd)
		}
		// A SIP URI of our domain without user=phone goes to the I-CSCF as it is.
		fwd, _ = r.deliver(pcscf, r.invite("sip:bob@ims.example.net", sr, "<sip:+15550100@ims.example.net>"))
		if len(fwd) != 1 || fwd[0].dest.Addr != icscf || fwd[0].m.RequestURI != "sip:bob@ims.example.net" {
			t.Errorf("home SIP URI: %v", fwd)
		}
	})
}

// §5.4.3.2 step 1 b), §5.4.3.3 step 1; the trust domain.
func TestOriginatingRefused(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		sr := r.registered("c1", ue).Get("Service-Route")
		for name, c := range map[string]struct {
			src  netip.AddrPort
			pai  string
			want int
		}{
			"outside the trust domain": {netip.MustParseAddrPort("203.0.113.5:5060"), "<sip:+15550100@ims.example.net>", 403},
			"barred identity":          {pcscf, "<" + public + ">", 403},
			"unknown identity":         {pcscf, "<sip:+15550111@ims.example.net>", 403},
			"no identity":              {pcscf, "", 403},
		} {
			if fwd, code := r.deliver(c.src, r.invite("tel:+15550199", sr, c.pai)); code != c.want || len(fwd) != 0 {
				t.Errorf("%s: %d", name, code)
			}
		}
	})
}

// §5.4.3.3 steps 1, 8, 10, 13; unregistered user item 3).
func TestTerminating(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		r.registered("c1", ue)
		r.requests()
		fwd, code := r.deliver(icscf, r.invite("sip:+15550100@ims.example.net;user=phone", "<sip:scscf.ims.example.net:6060;lr>", "<sip:+15550199@ims.example.net>"))
		if code != 0 || len(fwd) != 1 {
			t.Fatalf("code %d, %d forwarded", code, len(fwd))
		}
		m := fwd[0].m
		if fwd[0].dest.Addr != pcscf || m.RequestURI != ue || m.Get("Route") != "<sip:term@pcscf.ims.example.net;lr>" ||
			m.Get("P-Called-Party-ID") != "<sip:+15550100@ims.example.net;user=phone>" ||
			m.Get("Record-Route") != "<sip:scscf.ims.example.net:6060;lr;leg=term>" || strings.Contains(m.Get("P-Charging-Vector"), "orig-ioi") {
			t.Errorf("forwarded: %s", m.Bytes())
		}
		for ruri, want := range map[string]int{
			"tel:+15550199": 480, // not registered
			public:          404, // barred
		} {
			if _, code := r.deliver(icscf, r.invite(ruri, "<sip:scscf.ims.example.net:6060;lr>", "")); code != want {
				t.Errorf("%s: %d", ruri, code)
			}
		}
	})
}

// §5.4.3.2 step 5, §5.4.3.3 step 4 — an iFC that matches is refused until
// forwarding to an AS exists.
func TestRoutingFilterMatch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		r.h.data = strings.Replace(userData, "</ServiceProfile>", `<InitialFilterCriteria><Priority>30</Priority><TriggerPoint>
<ConditionTypeCNF>1</ConditionTypeCNF><SPT><Group>0</Group><Method>INVITE</Method></SPT></TriggerPoint>
<ApplicationServer><ServerName>sip:198.51.100.60:5060</ServerName></ApplicationServer></InitialFilterCriteria></ServiceProfile>`, 1)
		sr := r.registered("c1", ue).Get("Service-Route")
		r.requests()
		if _, code := r.deliver(pcscf, r.invite("tel:+15550199", sr, "<sip:+15550100@ims.example.net>")); code != 501 {
			t.Errorf("originating: %d", code)
		}
		if _, code := r.deliver(icscf, r.invite("tel:+15550100", "<sip:scscf.ims.example.net:6060;lr>", "")); code != 501 {
			t.Errorf("terminating: %d", code)
		}
	})
}

// §5.4.3.2, last paragraphs — a request in a dialog follows its Route; both
// of our Record-Route entries (originating and terminating) are removed.
func TestSubsequent(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		bye := func(route string) *sip.Message {
			m, err := sip.ParseDatagram([]byte("BYE " + ue + " SIP/2.0\r\nVia: SIP/2.0/UDP 198.51.100.10:5060;branch=z9hG4bKb" + fmt.Sprint(len(route)) + "\r\n" +
				"Max-Forwards: 69\r\nFrom: <sip:a@ims.example.net>;tag=a\r\nTo: <sip:b@ims.example.net>;tag=b\r\nCall-ID: d1\r\n" +
				"CSeq: 2 BYE\r\nRoute: " + route + "\r\nContent-Length: 0\r\n\r\n"))
			if err != nil {
				t.Fatal(err)
			}
			return m
		}
		fwd, code := r.deliver(pcscf, bye("<sip:scscf.ims.example.net:6060;lr;leg=term>, <sip:scscf.ims.example.net:6060;lr;leg=orig>, <sip:term@pcscf.ims.example.net;lr>"))
		if len(fwd) != 1 || fwd[0].dest.Addr != pcscf || fwd[0].m.Get("Route") != "<sip:term@pcscf.ims.example.net;lr>" ||
			fwd[0].m.Get("Record-Route") != "" {
			t.Fatalf("BYE: %v %d", fwd, code)
		}
		if _, code := r.deliver(pcscf, bye("<sip:term@pcscf.ims.example.net;lr>")); code != 403 {
			t.Errorf("not through us: %d", code)
		}
	})
}

type enumOnly struct{ noDNS }

func (enumOnly) LookupNAPTR(_ context.Context, name string) ([]resolve.NAPTR, error) {
	if name == "9.9.1.0.0.5.5.5.1.e164.example.net" {
		return []resolve.NAPTR{{Order: 10, Preference: 10, Flags: "u", Service: "E2U+sip", Regexp: `!^(.*)$!sip:\\1@ims.example.net!`}}, nil
	}
	return nil, nil
}

// §5.4.3.2 step 10 — static rules first (a route keeps the Request-URI), then ENUM.
func TestTranslate(t *testing.T) {
	r := newRig(t)
	r.s.dns = enumOnly{}
	r.s.set.Routing.Static = append([]staticRule{{match: regexp.MustCompilePOSIX(`^\+1666`), route: "sip:198.51.100.50:5060"}}, r.s.set.Routing.Static...)
	r.s.set.Routing.ENUMSuffix = "e164.example.net"
	for in, want := range map[string]destination{
		"tel:+16660001":                          {uri: "tel:+16660001", next: "sip:198.51.100.50:5060"},
		"tel:+15550199":                          {uri: "sip:+15550199@ims.example.net", next: "sip:198.51.100.20:5060"},
		"tel:+15550100199":                       {uri: "sip:+15550100199@ims.example.net", next: "sip:198.51.100.20:5060"}, // static rule first
		"tel:+44770099":                          {},                                                                        // nothing: refused
		"sip:+16660001@other.example;user=phone": {uri: "sip:+16660001@other.example;user=phone"},                           // not ours: not translated
	} {
		got, err := r.s.translate(context.Background(), in)
		got.how = ""
		if got != want || (want.uri == "") != (err != nil) {
			t.Errorf("%s: %+v %v", in, got, err)
		}
	}
	r.s.set.Routing.Static = nil
	if got, _ := r.s.translate(context.Background(), "tel:+15550019"); got.uri != "" {
		t.Errorf("no ENUM record: %+v", got)
	}
	// ENUM, with visual separators removed (RFC 3966 §5.1.1).
	if got, _ := r.s.translate(context.Background(), "tel:+1-555-001-99"); got.uri != "sip:+155500199@ims.example.net" || got.next != "sip:198.51.100.20:5060" {
		t.Errorf("ENUM: %+v", got)
	}
}

// A re-INVITE is record-routed with the entry it arrived on; the call's two
// entries stay different (see recordRoute).
func TestRecordRouteLegs(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		if a, b := r.s.recordRoute("orig"), r.s.recordRoute("term"); a == b {
			t.Fatalf("same entries: %s", a)
		}
		m, err := sip.ParseDatagram([]byte("INVITE " + ue + " SIP/2.0\r\nVia: SIP/2.0/UDP 198.51.100.10:5060;branch=z9hG4bKre1\r\n" +
			"Max-Forwards: 69\r\nFrom: <sip:a@ims.example.net>;tag=a\r\nTo: <sip:b@ims.example.net>;tag=b\r\nCall-ID: d2\r\n" +
			"CSeq: 3 INVITE\r\nContact: <sip:198.51.100.99>\r\nRoute: <sip:scscf.ims.example.net:6060;lr;leg=orig>, <sip:term@pcscf.ims.example.net;lr>\r\nContent-Length: 0\r\n\r\n"))
		if err != nil {
			t.Fatal(err)
		}
		fwd, _ := r.deliver(pcscf, m)
		if len(fwd) != 1 || fwd[0].m.Get("Record-Route") != "<sip:scscf.ims.example.net:6060;lr;leg=orig>" {
			t.Fatalf("re-INVITE: %v", fwd)
		}
	})
}
