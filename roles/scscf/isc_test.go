package scscf

import (
	"bytes"
	"io"
	"mime"
	"mime/multipart"
	"net/netip"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"vectorcore-ims/internal/cx"
	"vectorcore-ims/internal/sip"
	"vectorcore-ims/internal/transport"
)

var (
	tas  = netip.MustParseAddrPort("198.51.100.40:5060")
	smsc = netip.MustParseAddrPort("198.51.100.41:5060")
)

// A profile with four filters, out of priority order: the SMSC for initial
// registrations only (SESSION_TERMINATED), the TAS for every REGISTER with
// everything in the body, one for calls, and one of the unregistered part.
// The registered identity is barred, so the To is the tel URI.
const ifcData = `<IMSSubscription><PrivateID>` + private + `</PrivateID><ServiceProfile>
<PublicIdentity><BarringIndication>1</BarringIndication><Identity>` + public + `</Identity></PublicIdentity>
<PublicIdentity><Identity>tel:+15550100</Identity></PublicIdentity>
<InitialFilterCriteria><Priority>20</Priority>
 <TriggerPoint><ConditionTypeCNF>0</ConditionTypeCNF><SPT><Group>0</Group><Method>REGISTER</Method><Extension></Extension></SPT></TriggerPoint>
 <ApplicationServer><ServerName>sip:198.51.100.40:5060</ServerName><DefaultHandling>0</DefaultHandling><ServiceInfo>a&lt;b</ServiceInfo>
  <Extension><IncludeRegisterRequest/><IncludeRegisterResponse/></Extension></ApplicationServer></InitialFilterCriteria>
<InitialFilterCriteria><Priority>10</Priority>
 <TriggerPoint><ConditionTypeCNF>0</ConditionTypeCNF><SPT><Group>0</Group><Method>REGISTER</Method>
  <Extension><RegistrationType>0</RegistrationType></Extension></SPT></TriggerPoint>
 <ApplicationServer><ServerName>sip:198.51.100.41:5060</ServerName><DefaultHandling>1</DefaultHandling></ApplicationServer></InitialFilterCriteria>
<InitialFilterCriteria><Priority>30</Priority>
 <TriggerPoint><ConditionTypeCNF>1</ConditionTypeCNF><SPT><Group>0</Group><Method>INVITE</Method></SPT></TriggerPoint>
 <ApplicationServer><ServerName>sip:198.51.100.42:5060</ServerName></ApplicationServer></InitialFilterCriteria>
<InitialFilterCriteria><Priority>40</Priority>
 <TriggerPoint><ConditionTypeCNF>0</ConditionTypeCNF><SPT><Group>0</Group><Method>REGISTER</Method></SPT></TriggerPoint>
 <ApplicationServer><ServerName>sip:198.51.100.43:5060</ServerName></ApplicationServer><ProfilePartIndicator>1</ProfilePartIndicator></InitialFilterCriteria>
</ServiceProfile></IMSSubscription>`

// answerAS delivers a response from an application server.
func (r *rig) answerAS(q sent, code int, extra ...string) {
	resp := sip.NewResponse(q.m, code, "as")
	for i := 0; i+1 < len(extra); i += 2 {
		resp.Set(extra[i], extra[i+1])
	}
	r.l.HandleSIP(transport.Source{Network: "udp", Remote: q.dest.Addr, Local: self}, resp)
	synctest.Wait()
}

// TS 24.229 §5.4.1.2.2, §5.4.1.7, §5.4.1.7A; TS 29.228 Annex B.2.
func TestThirdPartyRegister(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		r.h.data = ifcData
		ok := r.registered("c1", ue)
		if ok.Get("P-Access-Network-Info") != "" {
			t.Error("P-Access-Network-Info in the 200") // §5.4.1.7
		}
		q := r.requests()
		if len(q) != 2 || q[0].dest.Addr != smsc || q[1].dest.Addr != tas {
			t.Fatalf("third-party REGISTERs: %d", len(q))
		}
		sm, as := q[0].m, q[1].m
		if sm.RequestURI != "sip:198.51.100.41:5060" || sm.Get("Content-Type") != "" || len(sm.Body) != 0 {
			t.Errorf("SMSC: %s", sm.Bytes())
		}
		if as.RequestURI != "sip:198.51.100.40:5060" || !strings.HasPrefix(as.Get("From"), "<sip:scscf.ims.example.net:6060>;tag=") ||
			as.Get("To") != "<tel:+15550100>" || as.Get("Contact") != "<sip:scscf.ims.example.net:6060>" ||
			as.Get("Expires") != "3600" || as.Get("P-Charging-Vector") != "icid-value=abc" ||
			!strings.HasPrefix(as.Get("P-Access-Network-Info"), "3GPP-E-UTRAN-FDD") {
			t.Errorf("TAS: %s", as.Bytes())
		}
		// §5.4.1.7A — three bodies in multipart/mixed.
		mt, params, err := mime.ParseMediaType(as.Get("Content-Type"))
		if err != nil || mt != "multipart/mixed" {
			t.Fatalf("Content-Type: %q", as.Get("Content-Type"))
		}
		mr := multipart.NewReader(bytes.NewReader(as.Body), params["boundary"])
		var types, starts []string
		for {
			p, err := mr.NextPart()
			if err != nil {
				break
			}
			b, _ := io.ReadAll(p)
			types = append(types, p.Header.Get("Content-Type"))
			starts = append(starts, string(b[:min(len(b), 200)]))
		}
		if len(types) != 3 || types[0] != "application/3gpp-ims+xml" || types[1] != "message/sip" || types[2] != "message/sip" ||
			!strings.Contains(starts[0], `<ims-3gpp version="1">`) || !strings.HasPrefix(starts[1], "REGISTER ") || !strings.HasPrefix(starts[2], "SIP/2.0 200") {
			t.Errorf("parts: %q %q", types, starts)
		}
		if !strings.Contains(string(as.Body), "<service-info>a&lt;b</service-info>") {
			t.Error("service-info not escaped")
		}

		r.answerAS(q[1], 200, "P-Charging-Vector", "icid-value=abc;term-ioi=tas-net")
		r.answerAS(q[0], 200)
		if r.s.ThirdParty.Load() != 2 || r.s.ThirdPartyFailed.Load() != 0 {
			t.Errorf("counters: %d sent, %d failed", r.s.ThirdParty.Load(), r.s.ThirdPartyFailed.Load())
		}
		r.requests()

		// A reregistration: the SMSC filter is for initial registrations only;
		// the TAS gets the same Call-ID, the next CSeq, at the address it answered from.
		prot := `Digest username="` + private + `", realm="` + realm + `", uri="sip:` + realm + `", nonce="", response="", integrity-protected="yes"`
		if r.send(r.register("c1", ue, 600, prot)).StatusCode != 200 {
			t.Fatal("reregistration")
		}
		q2 := r.requests()
		if len(q2) != 1 || q2[0].dest.Addr != tas || q2[0].m.Get("Call-ID") != as.Get("Call-ID") ||
			!strings.HasPrefix(q2[0].m.Get("CSeq"), "2 ") || q2[0].m.Get("Expires") != "600" {
			t.Fatalf("reregistration third-party REGISTERs: %v", q2)
		}
		r.answerAS(q2[0], 200)

		// §5.4.1.7 f) — deregistration: expiration zero, no body.
		dereg := r.register("c1", ue, 0, prot)
		if r.send(dereg).StatusCode != 200 {
			t.Fatal("deregistration")
		}
		q3 := r.requests()
		if len(q3) != 1 || q3[0].dest.Addr != tas || q3[0].m.Get("Expires") != "0" || len(q3[0].m.Body) != 0 || q3[0].m.Get("P-Charging-Vector") != "" {
			t.Fatalf("deregistration third-party REGISTERs: %v", q3)
		}
	})
}

// §5.4.1.5 — an expired registration: the ASs get expiration zero.
func TestThirdPartyExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		r.h.data = ifcData
		r.registered("c1", ue)
		for _, q := range r.requests() {
			r.answerAS(q, 200)
		}
		time.Sleep(3601 * time.Second)
		q := r.requests()
		if len(q) != 1 || q[0].dest.Addr != tas || q[0].m.Get("Expires") != "0" || q[0].m.Get("P-Access-Network-Info") != "" {
			t.Fatalf("after expiry: %v", q)
		}
	})
}

// compile — a bad expression or a repeated priority makes the profile unusable.
func TestUnusableFilters(t *testing.T) {
	for name, data := range map[string]string{
		"regex":    strings.Replace(ifcData, "<Method>INVITE</Method>", "<RequestURI>(</RequestURI>", 1),
		"priority": strings.Replace(ifcData, "<Priority>30</Priority>", "<Priority>20</Priority>", 1),
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := newRig(t)
				r.h.data = data
				c := r.send(r.register("c1", ue, 600, unprotected()))
				if got := r.send(r.register("c1", ue, 600, answer(t, c, xres))); got.StatusCode != 500 {
					t.Errorf("got %d", got.StatusCode)
				}
			})
		})
	}
}

func mustFilter(t *testing.T, xmlFilter string) filter {
	t.Helper()
	p, err := cx.ParseProfile([]byte(`<IMSSubscription><PrivateID>x</PrivateID><ServiceProfile>
<PublicIdentity><Identity>sip:a@b</Identity></PublicIdentity><InitialFilterCriteria><Priority>1</Priority>` + xmlFilter +
		`<ApplicationServer><ServerName>sip:as</ServerName></ApplicationServer></InitialFilterCriteria></ServiceProfile></IMSSubscription>`))
	if err != nil {
		t.Fatal(err)
	}
	sv, err := compile(p)
	if err != nil {
		t.Fatal(err)
	}
	return sv[0].filters[0]
}

func msg(t *testing.T, s string) *sip.Message {
	t.Helper()
	m, err := sip.ParseDatagram([]byte(strings.ReplaceAll(s, "\n", "\r\n")))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// TS 29.228 Annex B.2.3, C and F.
func TestFilterMatch(t *testing.T) {
	invite := msg(t, "INVITE tel:+15550123;phone-context=ims.example.net SIP/2.0\nVia: SIP/2.0/UDP 198.51.100.1;branch=z9hG4bK1\n"+
		"From: <sip:a@b>;tag=1\nTo: <tel:+15550123>\nCall-ID: x\nCSeq: 1 INVITE\nAccept-Contact: *;+g.3gpp.icsi-ref=\"urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel\", *;audio\n"+
		"Content-Type: application/sdp\nContent-Length: 30\n\nv=0\nm=audio 4000 RTP/AVP 0 8\n")
	register := msg(t, "REGISTER sip:ims.example.net SIP/2.0\nVia: SIP/2.0/UDP 198.51.100.1;branch=z9hG4bK1\n"+
		"From: <sip:a@b>;tag=1\nTo: <sip:a@b>\nCall-ID: x\nCSeq: 1 REGISTER\nContent-Length: 0\n\n")
	spt := func(neg, group, body string) string {
		return "<SPT><ConditionNegated>" + neg + "</ConditionNegated><Group>" + group + "</Group>" + body + "</SPT>"
	}
	tp := func(cnf string, spts ...string) string {
		return "<TriggerPoint><ConditionTypeCNF>" + cnf + "</ConditionTypeCNF>" + strings.Join(spts, "") + "</TriggerPoint>"
	}
	orig := trigger{m: invite, session: cx.OriginatingRegistered}
	term := trigger{m: invite, session: cx.TerminatingRegistered}
	for _, c := range []struct {
		name, xml string
		t         trigger
		want      bool
	}{
		{"no trigger", "", orig, true},
		{"method", tp("0", spt("0", "0", "<Method>INVITE</Method>")), orig, true},
		{"method case", tp("0", spt("0", "0", "<Method>invite</Method>")), orig, false},
		{"negated", tp("0", spt("1", "0", "<Method>INVITE</Method>")), orig, false},
		{"session case", tp("1", spt("0", "0", "<Method>INVITE</Method>"), spt("0", "1", "<SessionCase>0</SessionCase>")), term, false},
		{"CNF", tp("1", spt("0", "0", "<Method>INVITE</Method>"), spt("0", "1", "<SessionCase>0</SessionCase>")), orig, true},
		// (MESSAGE AND orig) OR (INVITE AND term)
		{"DNF", tp("0", spt("0", "0", "<Method>MESSAGE</Method>"), spt("0", "0", "<SessionCase>0</SessionCase>"),
			spt("0", "1", "<Method>INVITE</Method>"), spt("0", "1", "<SessionCase>1</SessionCase>")), term, true},
		{"DNF none", tp("0", spt("0", "0", "<Method>MESSAGE</Method>"), spt("0", "1", "<SessionCase>1</SessionCase>"), spt("0", "1", "<Method>BYE</Method>")), term, false},
		// One SPT in two groups: (INVITE OR MESSAGE) AND (INVITE OR orig).
		{"two groups", tp("1", "<SPT><Group>0</Group><Group>1</Group><Method>INVITE</Method></SPT>",
			spt("0", "0", "<Method>MESSAGE</Method>"), spt("0", "1", "<SessionCase>0</SessionCase>")), term, true},
		{"request URI tel", tp("0", spt("0", "0", "<RequestURI>^\\+1555</RequestURI>")), orig, true},
		{"request URI host", tp("0", spt("0", "0", "<RequestURI>ims\\.example</RequestURI>")), trigger{m: register}, true},
		{"header present", tp("0", spt("0", "0", "<SIPHeader><Header>accept-contact</Header></SIPHeader>")), orig, true},
		{"header absent", tp("0", spt("1", "0", "<SIPHeader><Header>^Server$</Header></SIPHeader>")), orig, true},
		{"header list value", tp("0", spt("0", "0", "<SIPHeader><Header>Accept-Contact</Header><Content>^\\*;audio$</Content></SIPHeader>")), orig, true},
		{"header content", tp("0", spt("0", "0", "<SIPHeader><Header>Accept-Contact</Header><Content>sms</Content></SIPHeader>")), orig, false},
		{"sdp", tp("0", spt("0", "0", "<SessionDescription><Line>^m$</Line><Content>^audio</Content></SessionDescription>")), orig, true},
		{"sdp video", tp("0", spt("0", "0", "<SessionDescription><Line>^m$</Line><Content>^video</Content></SessionDescription>")), orig, false},
		{"registration type", tp("0", spt("0", "0", "<Method>REGISTER</Method><Extension><RegistrationType>1</RegistrationType></Extension>")),
			trigger{m: register, regType: cx.InitialRegistration}, false},
		{"registration type any", tp("0", spt("0", "0", "<Method>REGISTER</Method>")), trigger{m: register, regType: cx.DeRegistrationType}, true},
	} {
		if got := mustFilter(t, c.xml).matches(c.t); got != c.want {
			t.Errorf("%s: got %v", c.name, got)
		}
	}
}

// §5.4.1.7, last paragraph — the SMSC's filter says SESSION_TERMINATED and it
// never answers: network-initiated deregistration (§5.4.1.5), "deactivated",
// SAR ADMINISTRATIVE_DEREGISTRATION, and the TAS gets expiration zero. A
// failure of the SESSION_CONTINUED TAS changes nothing.
func TestThirdPartySessionTerminated(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		r.h.data = ifcData
		r.registered("c1", ue)
		q := r.requests()
		if len(q) != 2 || q[1].dest.Addr != tas {
			t.Fatalf("third-party REGISTERs: %d", len(q))
		}
		r.answerAS(q[1], 500)
		if len(r.s.subs[private].regs) != 1 {
			t.Fatal("SESSION_CONTINUED failure ended the registration")
		}
		if ok := r.subscribe(r.subscribeReq("tel:+15550100", "tel:+15550100", true, 3600)); ok.StatusCode != 200 {
			t.Fatal("SUBSCRIBE")
		}
		for _, n := range r.requests() {
			r.answerAS(n, 200)
		}
		r.h.sars()
		time.Sleep(40 * time.Second) // the SMSC never answers: timer F
		synctest.Wait()
		if len(r.s.subs) != 0 || r.s.Deregistered.Load() != 1 {
			t.Fatalf("registration kept: %d subscribers", len(r.s.subs))
		}
		if s := r.h.sars(); len(s) != 1 || s[0] != cx.AdministrativeDereg {
			t.Errorf("SAR: %v", s)
		}
		n, reg := split(r.requests())
		if len(n) != 1 || doc(t, n[0].m).find("tel:+15550100").Contacts[0].Event != "deactivated" {
			t.Errorf("NOTIFYs: %v", n)
		}
		// The TAS filter matches every REGISTER (the SMSC's initial ones only):
		// expiration zero to its stored address.
		var toTAS bool
		for _, x := range reg {
			toTAS = toTAS || x.dest.Addr == tas && x.m.Get("Expires") == "0"
		}
		if !toTAS {
			t.Errorf("third-party deregistration: %v", reg)
		}
	})
}
