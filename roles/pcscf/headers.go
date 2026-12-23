package pcscf

import (
	"slices"
	"strings"

	"vectorcore-ims/internal/sip"
)

// digestParams splits "Digest a=b, c="d"" and keeps what it does not know.
func digestParams(v string) (string, []string)                     { return sip.DigestParams(v) }
func digestGet(v, name string) string                              { return sip.DigestGet(v, name) }
func digestWithout(v string, names ...string) string               { return sip.DigestWithout(v, names...) }
func mapHeader(m *sip.Message, name string, f func(string) string) { m.MapHeader(name, f) }

// fromUE cleans a request or response from a phone (TS 24.229 §5.2.1).
func fromUE(m *sip.Message) {
	m.Del("P-Charging-Function-Addresses") // 1)
	m.Del("P-Charging-Vector")
	mapHeader(m, "P-Access-Network-Info", func(v string) string { // 3)
		if hasParam(v, "network-provided") {
			return ""
		}
		return v
	})
	m.Del("Feature-Caps")                               // 5) no privileged senders exist here
	mapHeader(m, "Geolocation", func(v string) string { // 8)
		n, err := sip.ParseNameAddr(v)
		if err != nil {
			return v
		}
		n.Params.Del("loc-src")
		return n.String()
	})
	m.Del("P-Media-Authorization")
	// TS 24.229 §4.4.1, §4.4.5, RFC 6050 §5.1.2 — a P-Asserted-Service from a
	// sender that is not trusted is replaced or removed. Removed: the service is
	// the S-CSCF's to assert (§5.4.3.2). P-Preferred-Service is the phone's to send.
	m.Del("P-Asserted-Service")
}

// noEarlyMedia is TS 24.229 §5.2.6.4.1 and §5.2.6.4.2. The operator chose
// removing P-Early-Media over "inactive" (2026-12-03). No phone is authorized.
//
// OPEN: the same clauses ask for closed media until the 200; that needs media
// control (Milestone 3).
func noEarlyMedia(m *sip.Message) { m.Del("P-Early-Media") }

// toUE cleans a request or response for a phone (TS 24.229 §5.2.1).
// Restoration-Info may hold the IMSI, which goes only to trusted entities, and
// the phone is not one (§4.4.16, §7.2.11.6; §5.2.6.4.1 removes it too).
func toUE(m *sip.Message) {
	m.Del("Restoration-Info")
	m.Del("P-Charging-Function-Addresses")
	m.Del("P-Charging-Vector")
	m.Del("P-Media-Authorization")
	m.Del("P-Asserted-Service") // §4.4.5, RFC 6050 §5.1.2 — never sent outside the trust domain
	// TS 24.229 §4.4.2, RFC 3325 §7 — with Privacy "id" every P-Asserted-Identity
	// value is removed for the phone, which is outside the trust domain, display
	// name included (TS 23.228 §5.11.4.2 step 8). "id" itself stays in Privacy:
	// the phone tells a withheld identity by it (TS 24.607 §4.5.2.12).
	// TS 24.607 §4.5.2.9 — "header" asks for the same. The AS should have made it
	// "id"; there may be no AS that does.
	// No Privacy, or "none": the identity is sent (RFC 3325 §7).
	// "user" alone is about what the user's own phone wrote, such as From
	// (TS 24.607 §4.5.2.9); who wants "id" too must say so (RFC 3325 §9.3).
	//
	// OPEN: §4.4.4, RFC 7044 §10.1.2 — History-Info entries with Privacy
	// "history" should be checked here too. Not done yet.
	if privacy(m, "id", "header") {
		m.Del("P-Asserted-Identity")
	}
}

// privacy reports whether Privacy asks for one of the kinds (RFC 3323 §4.2).
func privacy(m *sip.Message, kinds ...string) bool {
	for _, h := range m.Headers {
		if !strings.EqualFold(h.Name, "Privacy") {
			continue
		}
		for _, v := range strings.FieldsFunc(h.Value, func(r rune) bool { return r == ';' || r == ',' }) {
			if slices.Contains(kinds, strings.ToLower(strings.TrimSpace(v))) {
				return true
			}
		}
	}
	return false
}

func hasParam(v, name string) bool {
	m := sip.Message{Headers: []sip.Header{{Name: "x", Value: v}}}
	values, err := m.List("x")
	if err != nil {
		return true // unreadable: treat as present, so it is removed
	}
	for _, value := range values {
		for i, p := range strings.Split(value, ";") {
			n, _, _ := strings.Cut(p, "=")
			if i > 0 && strings.EqualFold(strings.TrimSpace(n), name) {
				return true
			}
		}
	}
	return false
}

// uris returns the URIs of a list of name-addr values.
func uris(m *sip.Message, name string) ([]string, error) {
	list, err := m.List(name)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, v := range list {
		n, err := sip.ParseNameAddr(v)
		if err != nil {
			return nil, err
		}
		out = append(out, n.URI)
	}
	return out, nil
}

func sameURIs(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !sip.EqualURIs(a[i], b[i]) {
			return false
		}
	}
	return true
}

func bracket(list []string) []string {
	var out []string
	for _, u := range list {
		out = append(out, "<"+u+">")
	}
	return out
}

// chargingParam reads one parameter of P-Charging-Vector (RFC 7315 §5.6).
func chargingParam(m *sip.Message, name string) string {
	for _, p := range strings.Split(m.Get("P-Charging-Vector"), ";") {
		n, v, _ := strings.Cut(p, "=")
		if strings.EqualFold(strings.TrimSpace(n), name) {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// phoneIdentity finds which registered identity a P-Preferred-Identity value
// means. TS 24.229 §5.2.6.3.1 — sip:+number;user=phone is compared as tel.
func phoneIdentity(ids []sip.NameAddr, value string) (sip.NameAddr, bool) {
	n, err := sip.ParseNameAddr(value)
	if err != nil {
		return sip.NameAddr{}, false
	}
	u, err := sip.ParseURI(n.URI)
	if err != nil {
		return sip.NameAddr{}, false
	}
	asTel := ""
	if v, _ := u.Params.Get("user"); u.IsSIP() && strings.HasPrefix(u.User, "+") && strings.EqualFold(v, "phone") {
		asTel = "tel:" + u.User
	}
	for _, id := range ids {
		if sip.EqualURIs(id.URI, n.URI) || asTel != "" && sip.EqualURIs(id.URI, asTel) {
			return id, true
		}
	}
	return sip.NameAddr{}, false
}
