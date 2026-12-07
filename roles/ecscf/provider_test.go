package ecscf

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"vectorcore-ims/internal/multipart"
	"vectorcore-ims/internal/sip"
)

// Tests of what 911 service providers ask of the network handing them calls
// (ref: Motorola VESTA Router OSP interface specifications v3.0).

const options = `OPTIONS sip:ecscf.ims.example.net SIP/2.0
Via: SIP/2.0/UDP 198.51.100.80:5060;branch=z9hG4bKo1
Max-Forwards: 70
From: <sip:router.psap.example.net>;tag=o
To: <sip:ecscf.ims.example.net>
Call-ID: hb1
CSeq: 1 OPTIONS
Content-Length: 0

`

// RFC 3261 §11.2 — OPTIONS to us: 200 with Allow and Accept; from outside
// ims.trusted still 403; OPTIONS for an emergency URN is routed.
func TestOptionsAnswered(t *testing.T) {
	e := newECSCF(t)
	d := e.Route(req(t, psapSide, options))
	if d.Reject != 200 || len(d.Hops) != 0 {
		t.Fatalf("%+v", d)
	}
	r := parse(t, "SIP/2.0 200 OK\nVia: SIP/2.0/UDP 198.51.100.80:5060;branch=z9hG4bKo1\nFrom: <sip:a>;tag=o\nTo: <sip:b>\nCall-ID: hb1\nCSeq: 1 OPTIONS\nContent-Length: 0\n\n")
	d.OnResponse(r, true)
	if !strings.Contains(r.Get("Allow"), "INVITE") || !strings.Contains(r.Get("Accept"), "application/sdp") {
		t.Errorf("%s", r.Bytes())
	}
	if e.Rejected.Load() != 0 {
		t.Error("a 200 counted as rejected")
	}
	if d := e.Route(req(t, outsider, options)); d.Reject != 403 {
		t.Errorf("untrusted: %d", d.Reject)
	}
	byIP := req(t, psapSide, options, func(m *sip.Message) { m.RequestURI = "sip:198.51.100.5:5060" })
	if d := e.Route(byIP); d.Reject != 200 {
		t.Errorf("by address: %d", d.Reject)
	}
	sos := req(t, pcscf, options, func(m *sip.Message) { m.RequestURI = "urn:service:sos" })
	if d := e.Route(sos); d.Reject != 0 || len(d.Hops) == 0 {
		t.Errorf("OPTIONS urn:service:sos: %+v", d)
	}
}

// RFC 3261 §16.5, §16.6 — a 302 from the PSAP side: new branches to its
// Contacts, highest q first, as Request-URI; the charging headers stay off;
// a Contact already tried and max_redirects stop it.
func TestRedirectFollowed(t *testing.T) {
	e := newECSCF(t, func(s *Settings) { s.MaxRedirects = 1 })
	d := e.Route(req(t, pcscf, invite))
	if d.Recover == nil {
		t.Fatal("no Recover")
	}
	r := response(t, 302, "Contact: <sip:sos@198.51.100.85:5060>;q=0.5, <sip:sos@198.51.100.86:5060;transport=tcp>;q=0.9, <tel:+15550100911>\n")
	m, next, ok := d.Recover(r, true)
	if !ok || len(next.Hops) != 2 {
		t.Fatalf("%v %+v", ok, next)
	}
	h := next.Hops[0]
	if h.RequestURI != "sip:sos@198.51.100.86:5060;transport=tcp" || h.Dest.Network != "tcp" || h.Dest.Addr.String() != "198.51.100.86:5060" ||
		len(h.Route) != 0 || h.Wait != 5*time.Second {
		t.Errorf("first %+v", h)
	}
	if next.Hops[1].RequestURI != "sip:sos@198.51.100.85:5060" {
		t.Errorf("second %+v", next.Hops[1])
	}
	out := sentTo(m, h)
	if out.Get("P-Charging-Vector") != "" || out.Get("P-Charging-Function-Addresses") != "" || out.Get("Route") != "" {
		t.Errorf("sent: %s", out.Bytes())
	}
	if next.RecordRoute != d.RecordRoute || next.OnResponse == nil || next.TryNext == nil {
		t.Error("decision not kept")
	}
	// max_redirects 1: a second 302 goes back.
	if _, _, ok := next.Recover(response(t, 302, "Contact: <sip:x@198.51.100.87:5060>\n"), true); ok {
		t.Error("followed past max_redirects")
	}
	if e.Redirects.Load() != 1 {
		t.Errorf("redirects %d", e.Redirects.Load())
	}
	// Not a 3xx, or 0 redirects allowed: no.
	if _, _, ok := d.Recover(response(t, 486, ""), true); ok {
		t.Error("486 recovered")
	}
	e0 := newECSCF(t)
	if _, _, ok := e0.Route(req(t, pcscf, invite)).Recover(r, true); ok {
		t.Error("followed with max_redirects 0")
	}
	// The same Contact again is skipped (a redirect loop ends).
	e2 := newECSCF(t, func(s *Settings) { s.MaxRedirects = 5 })
	d2 := e2.Route(req(t, pcscf, invite))
	loop := response(t, 302, "Contact: <sip:sos@198.51.100.85:5060>\n")
	_, n2, ok := d2.Recover(loop, true)
	if !ok {
		t.Fatal("first redirect")
	}
	if _, _, ok := n2.Recover(loop, true); ok {
		t.Error("loop followed")
	}
}

// plain_urn: a sub-service goes as urn:service:sos to that PSAP only.
func TestPlainURN(t *testing.T) {
	e := newECSCF(t, func(s *Settings) {
		s.Routes["urn:service:sos"] = []Target{{PSAP: psap1, PlainURN: true}, {PSAP: psap2}}
	})
	d := e.Route(req(t, pcscf, invite, func(m *sip.Message) { m.RequestURI = "urn:service:sos.fire" }))
	if len(d.Hops) != 2 || d.Hops[0].RequestURI != "urn:service:sos" || d.Hops[1].RequestURI != "" {
		t.Errorf("%+v", d.Hops)
	}
	d = e.Route(req(t, pcscf, invite))
	if d.Hops[0].RequestURI != "" {
		t.Errorf("sos changed: %q", d.Hops[0].RequestURI)
	}
}

const locBody = "--b1\r\nContent-Type: application/sdp\r\n\r\nv=0\r\n\r\n--b1\r\n" +
	"Content-Type: application/pidf+xml\r\nContent-ID: <loc1@ims.example.net>\r\nContent-Disposition: render;handling=required\r\n\r\n<presence/>\r\n--b1--\r\n"

// §5.11.2 step 6 b) — toward the BGCF the location part becomes
// handling=optional; toward a PSAP the body is untouched.
func TestLocationOptionalToBGCF(t *testing.T) {
	e := newECSCF(t)
	d := e.Route(req(t, pcscf, invite, func(m *sip.Message) {
		m.Set("Content-Type", "multipart/mixed;boundary=b1")
		m.Body = []byte(locBody)
	}))
	r := req(t, pcscf, invite, func(m *sip.Message) {
		m.Set("Content-Type", "multipart/mixed;boundary=b1")
		m.Body = []byte(locBody)
	})
	toPSAP := sentTo(r.Msg, d.Hops[0])
	if string(toPSAP.Body) != locBody {
		t.Errorf("PSAP body changed")
	}
	toBGCF := sentTo(r.Msg, d.Hops[2])
	b, err := multipart.Parse(toBGCF.Get("Content-Type"), toBGCF.Body)
	if err != nil {
		t.Fatal(err)
	}
	if v := b.Parts[1].Header["content-disposition"]; v != "render;handling=optional" {
		t.Errorf("disposition %q", v)
	}
	if string(b.Parts[1].Content) != "<presence/>" || toBGCF.Get("Content-Length") != strconv.Itoa(len(toBGCF.Body)) {
		t.Errorf("body %q", toBGCF.Body)
	}
	// No disposition: render is added.
	m := parse(t, invite)
	m.Set("Content-Type", "multipart/mixed;boundary=b1")
	m.Body = []byte(strings.Replace(locBody, "Content-Disposition: render;handling=required\r\n", "", 1))
	locationOptional(m)
	b, _ = multipart.Parse(m.Get("Content-Type"), m.Body)
	if v := b.Parts[1].Header["content-disposition"]; v != "render;handling=optional" {
		t.Errorf("none: %q", v)
	}
}

func dataSettings(s *Settings) {
	s.AdditionalData = AdditionalData{Enabled: true, Listen: "127.0.0.1:8443", URL: "https://ecscf.ims.example.net:8443",
		CertFile: "c.crt", KeyFile: "c.key", Keep: time.Hour,
		ProviderName: "Example & Co", ProviderID: "urn:nena:companyid:EXMPL", ProviderIDSeries: "NENA",
		ContactURI: "tel:+15550100100", Languages: []string{"en", "es"}, ServiceType: "wireless", ServiceMobility: "Mobile"}
}

// RFC 7852 §6.1 — two Call-Info entries with HTTPS URIs and the purposes;
// the blocks are served to trusted addresses only, with their media types,
// one DataProviderReference in both.
func TestAdditionalData(t *testing.T) {
	e := newECSCF(t, dataSettings)
	r := req(t, pcscf, invite)
	e.Route(r)
	ci, _ := r.Msg.List("Call-Info")
	if len(ci) != 2 || !strings.HasPrefix(ci[0], "<https://ecscf.ims.example.net:8443/acd/") ||
		!strings.HasSuffix(ci[0], "/ProviderInfo>;purpose=EmergencyCallData.ProviderInfo") ||
		!strings.HasSuffix(ci[1], "/ServiceInfo>;purpose=EmergencyCallData.ServiceInfo") {
		t.Fatalf("%q", ci)
	}
	path := strings.TrimPrefix(strings.Split(ci[0], ">")[0], "<https://ecscf.ims.example.net:8443")
	get := func(remote, p string) (*http.Response, string) {
		w := httptest.NewRecorder()
		q := httptest.NewRequest("GET", p, nil)
		q.RemoteAddr = remote
		e.DataHandler().ServeHTTP(w, q)
		body, _ := io.ReadAll(w.Result().Body)
		return w.Result(), string(body)
	}
	res, body := get("198.51.100.80:40000", path)
	if res.StatusCode != 200 || res.Header.Get("Content-Type") != "application/EmergencyCallData.ProviderInfo+xml" ||
		!strings.Contains(body, "<ad:DataProviderString>Example &amp; Co</ad:DataProviderString>") ||
		!strings.Contains(body, "<ad:ProviderID>urn:nena:companyid:EXMPL</ad:ProviderID>") ||
		!strings.Contains(body, "<ad:TypeOfProvider>Telecom Provider</ad:TypeOfProvider>") ||
		!strings.Contains(body, "<ad:Language>en</ad:Language>\n<ad:Language>es</ad:Language>") {
		t.Errorf("%d %s", res.StatusCode, body)
	}
	ref := strings.Split(strings.Split(body, "<ad:DataProviderReference>")[1], "<")[0]
	res, svc := get("198.51.100.80:40000", strings.Replace(path, "ProviderInfo", "ServiceInfo", 1))
	if res.StatusCode != 200 || res.Header.Get("Content-Type") != "application/EmergencyCallData.ServiceInfo+xml" ||
		!strings.Contains(svc, "<svc:DataProviderReference>"+ref+"</svc:DataProviderReference>") ||
		!strings.Contains(svc, "<svc:ServiceType>wireless</svc:ServiceType>") || strings.Contains(svc, "ServiceEnvironment") ||
		!strings.HasSuffix(ref, "@ecscf.ims.example.net") {
		t.Errorf("%d %s", res.StatusCode, svc)
	}
	if res, _ := get("203.0.113.9:40000", path); res.StatusCode != 403 {
		t.Errorf("untrusted %d", res.StatusCode)
	}
	for _, p := range []string{"/acd/nothere/ProviderInfo", strings.Replace(path, "ProviderInfo", "DeviceInfo", 1), "/x"} {
		if res, _ := get("198.51.100.80:40000", p); res.StatusCode != 404 {
			t.Errorf("%s: %d", p, res.StatusCode)
		}
	}
	// Off: nothing added.
	r = req(t, pcscf, invite)
	newECSCF(t).Route(r)
	if r.Msg.Get("Call-Info") != "" {
		t.Error("Call-Info with additional data off")
	}
}

// Heartbeat: one OPTIONS per first hop (PSAP, BGCF, IBCF), Request-URI
// without lr; a final response of any code is up, a failure is down.
func TestHeartbeat(t *testing.T) {
	e := newECSCF(t, func(s *Settings) { s.Heartbeat = time.Hour })
	f := &fakeLayer{}
	e.layer = f
	for _, u := range e.beatURIs() {
		e.beats[u] = &Beat{URI: u}
		e.beat(u)
	}
	f.mu.Lock()
	sent := f.sent
	f.mu.Unlock()
	if len(sent) != 4 { // psap1, psap2, bgcf (sos); ibcf (sos.police)
		t.Fatalf("%d sent", len(sent))
	}
	m := sent[0].m
	if m.Method != "OPTIONS" || m.RequestURI != "sip:198.51.100.80:5060" || m.Get("Max-Forwards") != "70" ||
		!strings.HasPrefix(m.Get("From"), "<sip:ecscf.ims.example.net>;tag=") || m.Get("Via") == "" {
		t.Errorf("%s", m.Bytes())
	}
	sent[0].cb.Response(parse(t, "SIP/2.0 405 Method Not Allowed\nVia: SIP/2.0/UDP 198.51.100.5:5060;branch=z9hG4bKx\nFrom: <sip:a>;tag=o\nTo: <sip:b>\nCall-ID: x\nCSeq: 1 OPTIONS\nContent-Length: 0\n\n"))
	sent[1].cb.Failed(nil)
	beats := e.Beats()
	if len(beats) != 4 || !beats[0].Up || beats[0].Code != 405 || beats[0].LastOK.IsZero() || beats[1].Up ||
		beats[1].LastSent.IsZero() || beats[2].URI != bgcf || beats[3].URI != ibcf {
		t.Errorf("%+v", beats)
	}
}

// Settings applied while running: a new route is used by the next request,
// and its first hop gets a heartbeat.
func TestApplyRoutes(t *testing.T) {
	e := newECSCF(t, func(s *Settings) { s.Heartbeat = time.Hour })
	f := &fakeLayer{}
	e.layer = f
	set := e.Settings()
	set.Routes = map[string][]Target{"urn:service:sos": {{PSAP: "sip:198.51.100.88:5060;lr"}}}
	if err := e.Apply(set); err != nil {
		t.Fatal(err)
	}
	d := e.Route(req(t, pcscf, invite))
	if len(d.Hops) != 1 || d.Hops[0].Dest.Addr.String() != "198.51.100.88:5060" {
		t.Errorf("%+v", d.Hops)
	}
	for _, u := range e.beatURIs() {
		e.beat(u)
	}
	if b := e.Beats(); len(b) != 1 || b[0].URI != "sip:198.51.100.88:5060;lr" || b[0].LastSent.IsZero() {
		t.Errorf("%+v", b)
	}
	set.Routes = nil
	if e.Apply(set) == nil {
		t.Error("settings without urn:service:sos applied")
	}
}
