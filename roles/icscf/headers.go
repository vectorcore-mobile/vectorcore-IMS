package icscf

import (
	"crypto/rand"
	"encoding/hex"
	"strings"

	"vectorcore-ims/internal/sip"
)

// canonical returns the form of a public identity used on Cx, or "" if there
// is none. TS 23.003 §13.4 — "sip:username@domain" (RFC 3261 §10.3), and a tel
// URI as a global number "without parameters and visual separators".
func canonical(u sip.URI) string {
	switch {
	case u.IsSIP():
		if !u.HasUser {
			return "sip:" + u.Host
		}
		return "sip:" + u.User + "@" + u.Host
	case u.Scheme == "tel":
		num, _, _ := strings.Cut(u.Opaque, ";")
		// RFC 3966 §3 — visual-separator = "-" / "." / "(" / ")".
		num = strings.Map(func(r rune) rune {
			if strings.ContainsRune("-.()", r) {
				return -1
			}
			return r
		}, num)
		if len(num) < 2 || num[0] != '+' {
			// OPEN: TS 23.003 §13.4 — a local number (phone-context) has no
			// canonical form on Cx. Which identity does the I-CSCF query for it?
			return ""
		}
		return "tel:" + num
	}
	return ""
}

// telFromSIP is TS 24.229 §5.3.2.1 step 1b: a SIP URI that is not a GRUU, whose
// user part starts with "+" and with user=phone becomes a tel URI with that user
// part, which keeps the tel URI parameters (RFC 3261 §19.1.6). ok is false when
// the rule does not apply.
func telFromSIP(u sip.URI) (tel sip.URI, ok bool) {
	if !u.IsSIP() || !u.HasUser || !strings.HasPrefix(u.User, "+") || isGRUU(u) {
		return u, false
	}
	if v, _ := u.Params.Get("user"); !strings.EqualFold(v, "phone") {
		return u, false
	}
	return sip.URI{Scheme: "tel", Opaque: u.User}, true
}

// isGRUU reports a GRUU: RFC 5627 §3.1 — it carries the "gr" URI parameter.
func isGRUU(u sip.URI) bool {
	_, ok := u.Params.Get("gr")
	return ok
}

// privateFromTo is TS 24.229 §5.3.1.2: the private identity derived from the
// To header field, without the URI scheme, port, URI parameters and To header
// field parameters.
func privateFromTo(to string) string {
	n, err := sip.ParseNameAddr(to)
	if err != nil {
		return ""
	}
	u, err := sip.ParseURI(n.URI)
	if err != nil {
		return ""
	}
	if !u.IsSIP() {
		v, _, _ := strings.Cut(u.Opaque, ";")
		return v
	}
	if !u.HasUser {
		return u.Host
	}
	return u.User + "@" + u.Host
}

// visitedNetwork returns the first P-Visited-Network-ID value without its
// parameters and quotes, or "". RFC 7315 §5.3 — vnetwork-spec = (token /
// quoted-string) *(SEMI vnetwork-param).
//
// OPEN: RFC 7315 §5.3 allows several values (one per proxy that adds one).
// Which one names the visited network for the UAR? The first is taken; our
// P-CSCF sends one.
func visitedNetwork(m *sip.Message) string {
	list, err := m.List("P-Visited-Network-ID")
	if err != nil || len(list) == 0 {
		return ""
	}
	v := strings.TrimSpace(list[0])
	if strings.HasPrefix(v, `"`) {
		var b strings.Builder
		for i := 1; i < len(v); i++ {
			switch v[i] {
			case '\\': // RFC 3261 §25.1 quoted-pair
				if i+1 < len(v) {
					i++
					b.WriteByte(v[i])
				}
			case '"':
				return b.String()
			default:
				b.WriteByte(v[i])
			}
		}
		return "" // no closing quote
	}
	v, _, _ = strings.Cut(v, ";")
	return strings.TrimSpace(v)
}

// deRegistration reports a REGISTER that removes bindings. TS 29.229 §6.3.24 —
// DE_REGISTRATION when "the Expires field or expires parameter in Contact
// field" is zero. RFC 3261 §10.2.2: Contact "*" with Expires 0 removes all; a
// contact's expires parameter overrides the Expires header field (§10.2.1.1).
// A REGISTER with no Contact is a query (§10.2.3), not a removal.
func deRegistration(m *sip.Message) bool {
	contacts, err := m.List("Contact")
	if err != nil || len(contacts) == 0 {
		return false
	}
	header := strings.TrimSpace(m.Get("Expires"))
	for _, c := range contacts {
		if strings.TrimSpace(c) == "*" {
			if header != "0" {
				return false
			}
			continue
		}
		n, err := sip.ParseNameAddr(c)
		if err != nil {
			return false
		}
		e, ok := n.Params.Get("expires")
		if !ok {
			e = header
		}
		if strings.TrimSpace(e) != "0" {
			return false
		}
	}
	return true
}

// hasICID reports whether a P-Charging-Vector value has an icid-value
// parameter (RFC 7315 §5.6).
func hasICID(v string) bool {
	for _, p := range strings.Split(v, ";") {
		n, _, _ := strings.Cut(p, "=")
		if strings.EqualFold(strings.TrimSpace(n), "icid-value") {
			return true
		}
	}
	return false
}

// newICID returns a charging ID. TS 32.260 §5.1.2.2 — unique across networks
// for a month; how is left to us. 128 random bits, as the P-CSCF makes them.
func newICID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// withFlag returns a SIP URI with a parameter that has no value (such as "lr"),
// added once, or u unchanged if it is not a SIP URI.
func withFlag(u sip.URI, name string) sip.URI {
	if !u.IsSIP() {
		return u
	}
	if _, ok := u.Params.Get(name); ok {
		return u
	}
	u.Params = append(append(sip.Params(nil), u.Params...), sip.Param{Name: name})
	return u
}
