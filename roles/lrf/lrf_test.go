package lrf

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"vectorcore-ims/internal/multipart"
	"vectorcore-ims/internal/proxy"
	"vectorcore-ims/internal/sip"
	"vectorcore-ims/internal/transport"
)

var ecscf = netip.MustParseAddrPort("198.51.100.5:5060")

func settings() Settings {
	return Settings{
		Addr:    netip.MustParseAddrPort("198.51.100.70:5060"),
		Host:    "lrf.ims.example.net",
		Trusted: []netip.Prefix{netip.MustParsePrefix("198.51.100.5/32")},
		IOI:     "ims.example.net",
		Routes: map[string][]string{
			"urn:service:sos":        {"sip:198.51.100.80:5060;lr", "sip:198.51.100.81:5060;transport=tcp;lr"},
			"urn:service:sos.police": {"sip:198.51.100.82:5060;lr"},
		},
		Locate: true,
		GMLC:   GMLC{URL: "http://192.0.2.30:9210/", ClientID: "lrf", Password: "pw", Timeout: 5 * time.Second},
	}
}

func newLRF(t *testing.T, pos Position, err error, change ...func(*Settings)) (*LRF, *[]string) {
	t.Helper()
	s := settings()
	for _, c := range change {
		c(&s)
	}
	l, e := New(s, slog.New(slog.DiscardHandler))
	if e != nil {
		t.Fatal(e)
	}
	var asked []string
	l.locate = func(_ context.Context, _ GMLC, msisdn string) (Position, error) {
		asked = append(asked, msisdn)
		return pos, err
	}
	return l, &asked
}

const sdp = "v=0\r\no=- 1 1 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\nm=audio 4000 RTP/AVP 0\r\n"

// invite is an emergency INVITE as the E-CSCF sends it to the LRF
// (TS 24.229 §5.11.3), after the proxy removed our Route entry.
func invite(t *testing.T, extra string) *proxy.Request {
	t.Helper()
	m, err := sip.ParseDatagram([]byte("INVITE urn:service:sos.police SIP/2.0\r\n" +
		"Via: SIP/2.0/UDP 198.51.100.5:5060;branch=z9hG4bK1\r\nMax-Forwards: 68\r\n" +
		"From: <sip:+15550001111@ims.example.net>;tag=ue\r\nTo: <urn:service:sos.police>\r\nCall-ID: sos1\r\nCSeq: 1 INVITE\r\n" +
		"Contact: <sip:192.0.2.1:5060>;+sip.instance=\"<urn:gsma:imei:35000000-000000-0>\"\r\n" +
		"P-Asserted-Identity: <sip:+15550001111@ims.example.net;user=phone>, <tel:+1-555-000-1111>\r\n" +
		"P-Charging-Vector: icid-value=abc;orig-ioi=ims.example.net\r\n" +
		extra + "Content-Type: application/sdp\r\nContent-Length: " + itoa(len(sdp)) + "\r\n\r\n" + sdp))
	if err != nil {
		t.Fatal(err)
	}
	return &proxy.Request{Src: transport.Source{Network: "udp", Remote: ecscf}, Msg: m}
}

func itoa(n int) string { return strconv.Itoa(n) }

// answer is the 300 the proxy sends for a decision.
func answer(t *testing.T, req *proxy.Request, d proxy.Decision) *sip.Message {
	t.Helper()
	if d.Reject == 0 {
		t.Fatalf("no answer: %+v", d)
	}
	r := sip.NewResponse(req.Msg, d.Reject, "lrf")
	if d.OnResponse != nil {
		d.OnResponse(r, true)
	}
	out, err := sip.ParseDatagram(r.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	return out
}

type contact struct {
	uri    sip.URI
	q      string
	fields map[string]string
}

func contacts(t *testing.T, r *sip.Message) []contact {
	t.Helper()
	list, _ := r.List("Contact")
	var out []contact
	for _, v := range list {
		n, err := sip.ParseNameAddr(v)
		if err != nil {
			t.Fatal(err)
		}
		u, err := sip.ParseURI(n.URI)
		if err != nil {
			t.Fatal(err)
		}
		f, err := u.HeaderFields()
		if err != nil {
			t.Fatal(err)
		}
		c := contact{uri: u, fields: map[string]string{}}
		c.q, _ = n.Params.Get("q")
		for _, h := range f {
			c.fields[h.Name] = h.Value
		}
		out = append(out, c)
	}
	return out
}

// TS 24.229 §5.12.2 items 1, 2, 3, 6 b): 300, the PSAPs of the URN in order,
// the charging vector, and the GMLC's location by value.
func TestRedirectWithLocation(t *testing.T) {
	l, asked := newLRF(t, Position{Lat: 39.828300, Lon: -98.579500, Radius: 250, Time: time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)}, nil)
	req := invite(t, "")
	r := answer(t, req, l.Route(req))
	if r.StatusCode != 300 {
		t.Fatalf("%d", r.StatusCode)
	}
	if len(*asked) != 1 || (*asked)[0] != "15550001111" {
		t.Errorf("GMLC asked for %v", *asked)
	}
	if pcv := r.Get("P-Charging-Vector"); pcv != "icid-value=abc;orig-ioi=ims.example.net;term-ioi=ims.example.net" {
		t.Errorf("P-Charging-Vector %q", pcv)
	}
	cs := contacts(t, r)
	if len(cs) != 1 || cs[0].q != "1.0" || cs[0].uri.Host != "198.51.100.82" {
		t.Fatalf("%+v", cs)
	}
	f := cs[0].fields
	if f["Geolocation-Routing"] != "yes" || !strings.HasPrefix(f["Geolocation"], "<cid:lrf-") ||
		!strings.HasPrefix(f["Content-Type"], "multipart/mixed;boundary=") {
		t.Errorf("fields %q", f)
	}
	cid := strings.TrimSuffix(strings.TrimPrefix(f["Geolocation"], "<cid:"), ">")
	body, err := multipart.Parse(f["Content-Type"], []byte(f["body"]))
	if err != nil || len(body.Parts) != 2 {
		t.Fatalf("%v\n%s", err, f["body"])
	}
	if body.Parts[0].ContentType() != "application/sdp" || string(body.Parts[0].Content) != sdp {
		t.Errorf("first part %q", body.Parts[0].Content)
	}
	pidf := body.Parts[1]
	if pidf.ContentType() != "application/pidf+xml" || pidf.Header["content-id"] != "<"+cid+">" {
		t.Errorf("PIDF part %v", pidf.Header)
	}
	for _, want := range []string{`<gml:pos>39.828300 -98.579500</gml:pos>`, `<gs:radius uom="urn:ogc:def:uom:EPSG::9001">250.0</gs:radius>`,
		`<dm:deviceID>urn:gsma:imei:35000000-000000-0</dm:deviceID>`, `entity="sip:+15550001111@ims.example.net;user=phone"`,
		`<dm:timestamp>2026-12-12T10:00:00Z</dm:timestamp>`} {
		if !strings.Contains(string(pidf.Content), want) {
			t.Errorf("PIDF-LO lacks %s:\n%s", want, pidf.Content)
		}
	}
}

// RFC 3261 §20.10 — several PSAPs: q from 1.0 down; a URN without a route
// uses the one above it (RFC 5031 §3); an emergency number is taken as sos.
func TestRedirectPSAPs(t *testing.T) {
	l, _ := newLRF(t, Position{}, errors.New("no"))
	for ruri, want := range map[string]string{"urn:service:sos.fire": "198.51.100.80", "tel:911": "198.51.100.80",
		"urn:service:sos.police.x": "198.51.100.82"} {
		req := invite(t, "")
		req.Msg.RequestURI = ruri
		cs := contacts(t, answer(t, req, l.Route(req)))
		if cs[0].uri.Host != want {
			t.Errorf("%s: %+v", ruri, cs)
		}
		if want == "198.51.100.80" && (len(cs) != 2 || cs[0].q != "1.0" || cs[1].q != "0.9" || cs[1].uri.String() != "sip:198.51.100.81:5060;transport=tcp;lr") {
			t.Errorf("%s: %+v", ruri, cs)
		}
		if len(cs[0].fields) != 0 {
			t.Errorf("%s: location without one from the GMLC", ruri)
		}
	}
}

// No location asked: not enabled; the caller's own location present
// (RFC 6442 §4.1), unless add_when_present; no global number.
func TestNoLocation(t *testing.T) {
	geo := "Geolocation: <cid:ue@phone>\r\nGeolocation-Routing: yes\r\n"
	for name, tc := range map[string]struct {
		extra  string
		change func(*Settings)
		pai    string
		asked  bool
	}{
		"disabled":          {"", func(s *Settings) { s.Locate = false }, "", false},
		"location present":  {geo, func(*Settings) {}, "", false},
		"add when present":  {geo, func(s *Settings) { s.AddWhenPresent = true }, "", true},
		"no global number":  {"", func(*Settings) {}, "<tel:5550001;phone-context=example.net>", false},
		"sip without phone": {"", func(*Settings) {}, "<sip:alice@ims.example.net>", false},
	} {
		l, asked := newLRF(t, Position{Lat: 1, Lon: 2, Radius: 3}, nil, tc.change)
		req := invite(t, tc.extra)
		if tc.pai != "" {
			req.Msg.Set("P-Asserted-Identity", tc.pai)
		}
		cs := contacts(t, answer(t, req, l.Route(req)))
		if (len(*asked) == 1) != tc.asked || (len(cs[0].fields) > 0) != tc.asked {
			t.Errorf("%s: asked %v, fields %v", name, *asked, cs[0].fields)
		}
		if tc.asked && !strings.HasPrefix(cs[0].fields["Geolocation"], "<cid:ue@phone>, <cid:lrf-") {
			t.Errorf("%s: new location not last (RFC 6442 §4.1): %q", name, cs[0].fields["Geolocation"])
		}
	}
}

// A received multipart body gives its parts, then the PIDF-LO; no body: the
// PIDF-LO alone; no +sip.instance: a <tuple>.
func TestBodies(t *testing.T) {
	l, _ := newLRF(t, Position{Lat: 1, Lon: 2, Radius: 3}, nil)
	req := invite(t, "")
	mp := "--b1\r\nContent-Type: application/sdp\r\n\r\n" + sdp + "\r\n--b1\r\nContent-Type: application/pidf+xml\r\nContent-ID: <ue@phone>\r\n\r\n<presence/>\r\n--b1--\r\n"
	req.Msg.Set("Content-Type", "multipart/mixed;boundary=b1")
	req.Msg.Body = []byte(mp)
	f := contacts(t, answer(t, req, l.Route(req)))[0].fields
	body, err := multipart.Parse(f["Content-Type"], []byte(f["body"]))
	if err != nil || len(body.Parts) != 3 || body.Parts[1].Header["content-id"] != "<ue@phone>" || string(body.Parts[0].Content) != sdp {
		t.Fatalf("%v\n%s", err, f["body"])
	}
	req = invite(t, "")
	req.Msg.Body = nil
	req.Msg.Del("Content-Type")
	req.Msg.Del("Contact")
	f = contacts(t, answer(t, req, l.Route(req)))[0].fields
	body, err = multipart.Parse(f["Content-Type"], []byte(f["body"]))
	if err != nil || len(body.Parts) != 1 || !strings.Contains(string(body.Parts[0].Content), `<tuple id="network">`) {
		t.Fatalf("%v\n%s", err, f["body"])
	}
}

// Only the E-CSCF may ask; a request inside a dialog gets 481.
func TestRefused(t *testing.T) {
	l, _ := newLRF(t, Position{}, nil)
	req := invite(t, "")
	req.Src.Remote = netip.MustParseAddrPort("203.0.113.9:5060")
	if d := l.Route(req); d.Reject != 403 {
		t.Errorf("untrusted: %d", d.Reject)
	}
	req = invite(t, "")
	req.Msg.Set("To", "<urn:service:sos>;tag=x")
	if d := l.Route(req); d.Reject != 481 {
		t.Errorf("in dialog: %d", d.Reject)
	}
	if !l.Local(sip.URI{Scheme: "sip", Host: "lrf.ims.example.net"}) || l.Local(sip.URI{Scheme: "sip", Host: "other"}) {
		t.Error("Local")
	}
}

// OMA MLP 3.5 §5.2.3.3 over HTTP (§5.6), against a fake GMLC.
func TestLocate(t *testing.T) {
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = string(b)
		_, _ = w.Write([]byte(specAnswer))
	}))
	defer srv.Close()
	g := GMLC{URL: srv.URL, ClientID: "lrf", Password: "p<w", Timeout: 3 * time.Second}
	pos, err := locate(context.Background(), srv.Client(), g, "15550001111")
	if err != nil {
		t.Fatal(err)
	}
	if pos.Lat < 30.41 || pos.Lat > 30.42 || pos.Lon > -45.46 || pos.Lon < -45.47 || pos.Radius != 15 {
		t.Errorf("%+v", pos)
	}
	for _, want := range []string{`<id>lrf</id><pwd>p&lt;w</pwd>`, `<eme_lir ver="3.5.0" res_type="SYNC">`,
		`<msid type="MSISDN">15550001111</msid>`, `<resp_req type="LOW_DELAY"/><resp_timer>3</resp_timer>`} {
		if !strings.Contains(got, want) {
			t.Errorf("request lacks %s:\n%s", want, got)
		}
	}
}

// specAnswer is the eme_lia example of OMA MLP 3.5 (§5.2.3.3.2), with the
// EME_MSID of the spec's example.
const specAnswer = `<?xml version="1.0"?><svc_result ver="3.5.0"><eme_lia ver="3.5.0">
  <eme_pos>
    <msid type="EME_MSID">520002-51-431172-6-06</msid>
    <pd>
      <time utc_off="+0300">20020623134453</time>
      <shape>
        <CircularArea srsName="www.epsg.org#4326">
          <coord><X>30 24 43.53N</X><Y>45 28 09.534W</Y></coord>
          <radius>15</radius>
        </CircularArea>
      </shape>
    </pd>
  </eme_pos>
</eme_lia></svc_result>`

func TestParseAnswers(t *testing.T) {
	for name, tc := range map[string]struct {
		body string
		ok   bool
	}{
		"spec":    {specAnswer, true},
		"poserr":  {`<svc_result ver="3.5.0"><eme_lia ver="3.5.0"><eme_pos><msid>1</msid><poserr><result resid="6">POSITION METHOD FAILURE</result><time>20261212100000</time></poserr></eme_pos></eme_lia></svc_result>`, false},
		"result":  {`<svc_result ver="3.5.0"><eme_lia ver="3.5.0"><result resid="4">UNKNOWN SUBSCRIBER</result></eme_lia></svc_result>`, false},
		"gem":     {`<gem ver="3.5.0"><result resid="108">SERVICE NOT SUPPORTED</result></gem>`, false},
		"slia":    {`<svc_result ver="3.5.0"><slia ver="3.5.0"/></svc_result>`, false},
		"bad lat": {strings.Replace(specAnswer, "30 24 43.53N", "91 00 00N", 1), false},
		"lon E/W": {strings.Replace(specAnswer, "45 28 09.534W", "45 28 09.534N", 1), false},
		"garbage": {"not xml", false},
	} {
		_, err := parseEmeLIA([]byte(tc.body))
		if (err == nil) != tc.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func FuzzParseEmeLIA(f *testing.F) {
	f.Add([]byte(specAnswer))
	f.Add([]byte(`<gem ver="3.5.0"><result resid="1">SYSTEM FAILURE</result></gem>`))
	f.Fuzz(func(t *testing.T, b []byte) {
		p, err := parseEmeLIA(b)
		if err == nil && (p.Lat < -90 || p.Lat > 90 || p.Lon < -180 || p.Lon > 180 || p.Radius < 0) {
			t.Fatalf("%+v", p)
		}
	})
}
