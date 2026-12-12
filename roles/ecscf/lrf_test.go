package ecscf

import (
	"strings"
	"testing"
	"time"

	"vectorcore-ims/internal/sip"
)

const lrfURI = "sip:198.51.100.70:5060;lr"

func withLRF(byValue bool) func(*Settings) {
	return func(s *Settings) {
		s.LRF = LRF{Enabled: true, URI: lrfURI, Timeout: 6 * time.Second, ByValue: byValue}
	}
}

// lrfBody is what an LRF sends by value (§5.12.2 item 6 b) iii).
const lrfBody = "--b1\r\nContent-Type: application/pidf+xml\r\nContent-ID: <loc1@lrf>\r\n\r\n<presence/>\r\n--b1--\r\n"

// lrfContact is a Contact value of an LRF's 300 with location by value
// (§5.12.2 items 4, 6 b)).
func lrfContact(t *testing.T, psap string, fields []sip.URIHeader) string {
	t.Helper()
	u, err := sip.ParseURI(psap)
	if err != nil {
		t.Fatal(err)
	}
	u.SetHeaderFields(fields)
	return "<" + u.String() + ">"
}

var byValue = []sip.URIHeader{
	{Name: "Geolocation", Value: "<cid:loc1@lrf>"},
	{Name: "Geolocation-Routing", Value: "yes"},
	{Name: "Content-Type", Value: "multipart/mixed;boundary=b1"},
	{Name: "body", Value: lrfBody},
	{Name: "X-Other", Value: "left out"},
}

// TS 24.229 §5.11.3 — with an LRF, the request goes there first, Request-URI
// kept, type 3 orig-ioi; every final answer goes to Recover.
func TestLRFAskedFirst(t *testing.T) {
	e := newECSCF(t, withLRF(true))
	d := e.Route(req(t, pcscf, invite))
	if len(d.Hops) != 1 {
		t.Fatalf("%+v", d.Hops)
	}
	h := d.Hops[0]
	if h.Dest.Addr.String() != "198.51.100.70:5060" || h.RequestURI != "" || h.Route[0] != "<"+lrfURI+">" ||
		h.Timeout != 6*time.Second || h.Wait != 0 {
		t.Errorf("LRF hop %+v", h)
	}
	out := sentTo(req(t, pcscf, invite).Msg, h)
	if pcv := out.Get("P-Charging-Vector"); pcv != "icid-value=abc;orig-ioi=ims.example.net" {
		t.Errorf("P-Charging-Vector %q", pcv)
	}
	if d.TryNext(404) || d.TryNext(500) || d.TryNext(302) || d.Recover == nil {
		t.Error("answers must reach Recover")
	}
	if e.LRFQueries.Load() != 1 {
		t.Error("count")
	}
}

// §5.11.3 a), c), f) — the LRF's PSAPs first (q order; tel and no-lr
// Contacts skipped), then the configured routes; location by value applied.
func TestLRFRedirect(t *testing.T) {
	e := newECSCF(t, withLRF(true))
	d := e.Route(req(t, pcscf, invite))
	contact := lrfContact(t, "sip:198.51.100.88:5060;lr", append(byValue, sip.URIHeader{Name: "P-Asserted-Identity", Value: "<tel:+15550109999>"})) +
		";q=0.9, <sip:198.51.100.89:5060>;q=1, <tel:+15550100911>, " + lrfContact(t, "sip:198.51.100.87:5060;lr", nil) + ";q=0.5"
	m, next, ok := d.Recover(response(t, 300, "Contact: "+contact+"\n"), true)
	if !ok || len(next.Hops) != 5 {
		t.Fatalf("%v %d hops", ok, len(next.Hops))
	}
	h := next.Hops[0]
	if h.Dest.Addr.String() != "198.51.100.88:5060" || h.Route[0] != "<sip:198.51.100.88:5060;lr>" || h.RequestURI != "" ||
		h.Wait != 5*time.Second {
		t.Errorf("first %+v", h)
	}
	if next.Hops[1].Dest.Addr.String() != "198.51.100.87:5060" || next.Hops[2].Dest.Addr.String() != "198.51.100.80:5060" {
		t.Errorf("order: %v then %v", next.Hops[1].Dest, next.Hops[2].Dest)
	}
	out := sentTo(m, h)
	if string(out.Body) != lrfBody || out.Get("Content-Type") != "multipart/mixed;boundary=b1" ||
		out.Get("Geolocation") != "<cid:loc1@lrf>" || out.Get("Geolocation-Routing") != "yes" ||
		out.Get("P-Asserted-Identity") != "<tel:+15550109999>" || out.Get("X-Other") != "" ||
		out.Get("P-Charging-Vector") != "" || out.RequestURI != "urn:service:sos" {
		t.Errorf("sent:\n%s", out.Bytes())
	}
	// The second Contact has no header fields: the request as it was.
	if out := sentTo(m, next.Hops[1]); len(out.Body) != 0 || !strings.Contains(out.Get("P-Asserted-Identity"), "+15550001111") {
		t.Errorf("second:\n%s", out.Bytes())
	}
	if next.Recover == nil || next.TryNext == nil || !next.TryNext(404) || next.OnResponse == nil {
		t.Error("PSAP handling not kept")
	}
	if e.LRFRedirects.Load() != 1 || e.LRFFallbacks.Load() != 0 {
		t.Error("count")
	}
}

// §5.11.3 f) — location_by_value false: only the PSAP is taken; and a
// Contact without body is not location by value.
func TestLRFByValueOff(t *testing.T) {
	for name, tc := range map[string]struct {
		byValue bool
		fields  []sip.URIHeader
	}{
		"policy off": {false, byValue},
		"no body":    {true, byValue[:3]},
	} {
		e := newECSCF(t, withLRF(tc.byValue))
		d := e.Route(req(t, pcscf, invite))
		m, next, ok := d.Recover(response(t, 300, "Contact: "+lrfContact(t, "sip:198.51.100.88:5060;lr", tc.fields)+"\n"), true)
		if !ok {
			t.Fatal(name)
		}
		out := sentTo(m, next.Hops[0])
		if len(out.Body) != 0 || out.Get("Geolocation") != "" || out.Get("Content-Type") != "" {
			t.Errorf("%s:\n%s", name, out.Bytes())
		}
	}
}

// §5.11.3 — no 3xx in time, or another answer, or no usable Contact: the
// configured routes ("default URI value").
func TestLRFFallback(t *testing.T) {
	e := newECSCF(t, withLRF(true))
	for _, r := range []*sip.Message{nil, response(t, 500, ""), response(t, 404, ""),
		response(t, 302, "Contact: <tel:+15550100911>\n")} {
		d := e.Route(req(t, pcscf, invite))
		_, next, ok := d.Recover(r, false)
		if !ok || len(next.Hops) != 3 || next.Hops[0].Dest.Addr.String() != "198.51.100.80:5060" {
			t.Errorf("%v: %v %+v", r, ok, next.Hops)
		}
	}
	if e.LRFFallbacks.Load() != 4 {
		t.Errorf("fallbacks %d", e.LRFFallbacks.Load())
	}
	// emergency.lrf.enabled false: no LRF hop at all.
	if d := newECSCF(t).Route(req(t, pcscf, invite)); d.Hops[0].Dest.Addr.String() != "198.51.100.80:5060" {
		t.Errorf("without LRF %+v", d.Hops[0])
	}
}

func TestLRFSettings(t *testing.T) {
	for name, change := range map[string]func(*Settings){
		"no lr":   func(s *Settings) { s.LRF.URI = "sip:198.51.100.70" },
		"timeout": func(s *Settings) { s.LRF.Timeout = 64 * s.Timers.T1 },
		"zero":    func(s *Settings) { s.LRF.Timeout = 0 },
	} {
		s := settings()
		withLRF(true)(&s)
		change(&s)
		if s.Validate() == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
