package ibcf

import (
	"strings"

	"vectorcore-ims/internal/sip"
)

// Screening at the trust domain boundary (TS 24.229 §4.4), for messages to
// and from an untrusted peer. Header fields the clause says "shall" be
// removed are; for those where the entity "will need to determine" (local
// policy), the choice is noted at each one.

// boundary are removed from every message crossing to or from an untrusted
// peer.
var boundary = []string{
	"P-Access-Network-Info",        // §4.4.3, RFC 7315
	"Feature-Caps",                 // §4.4.13; §5.10.3.2, §5.10.3.3 step 5
	"P-Private-Network-Indication", // §4.4.10; §5.10.3.2 step 1A: no peer is configured for private traffic
	"Relayed-Charge",               // §4.4.17
	"Service-Interact-Info",        // §4.4.18
	"Cellular-Network-Info",        // §4.4.19
	// §4.4.6 — priority verification (§3.1) is not supported: removed.
	"Resource-Priority",
	// §5.10.3.2 (from an untrusted domain), §5.10.2.2 step 8 ("depending on
	// operator policy") and §5.10.3.3 step 6.
	"P-Charging-Vector",
	"P-Charging-Function-Addresses",
	// Local policy ("will need to determine"): removed, as information of
	// one operator's network or not meaningful across it (operator decision
	// 2026-12-12).
	"P-Asserted-Service",  // §4.4.5, RFC 6050
	"P-Profile-Key",       // §4.4.8
	"P-Served-User",       // §4.4.9
	"Restoration-Info",    // §4.4.16
	"Response-Source",     // §4.4.20
	"Attestation-Info",    // §4.4.21
	"Origination-Id",      // §4.4.22
	"Additional-Identity", // §4.4.23
	"Priority-Verstat",    // §4.4.24
	// §5.10.6.2 "may omit ... any received SIP header fields" (local
	// policy): used in registration only (RFC 7315 §4.3), which does not
	// cross here.
	"P-Visited-Network-ID",
}

// OPEN: §4.4.4 / RFC 7044 §10.1.2 — History-Info entries should be checked
// one by one at the boundary. Until then the whole header field is removed
// toward an untrusted peer (nothing private leaks) and kept from one
// (operator decision 2026-12-12).
// §4.4.11 — P-Early-Media is passed both ways (operator decision 2026-12-12).
// OPEN: RFC 5009 gate control is not done here.

// screenOut changes a message sent to an untrusted peer.
func screenOut(m *sip.Message) {
	for _, h := range boundary {
		m.Del(h)
	}
	m.Del("History-Info")
	if !m.IsRequest() {
		m.Del("Reason") // §4.4.7, RFC 6432
	}
	privacy(m)
	uriParams(m)
}

// screenIn changes a message received from an untrusted peer. identity: its
// asserted identity is accepted (Peer.AcceptIdentity).
func screenIn(m *sip.Message, identity bool) {
	for _, h := range boundary {
		m.Del(h)
	}
	// RFC 3325 §5 — an asserted identity from an element not trusted is
	// replaced or removed (§4.4.2), unless the operator trusts it for this.
	if identity {
		oneIdentity(m)
	} else {
		m.Del("P-Asserted-Identity")
	}
	m.Del("P-Preferred-Identity") // RFC 3325 §6 hint for an authenticating proxy: none here
	uriParams(m)
}

// oneIdentity leaves in P-Asserted-Identity the first SIP or SIPS URI and the
// first tel URI: RFC 3325 §9.1 allows one value, or two of which one is each.
// Display names stay. Privacy is not touched: "id" goes with the identity, and
// the P-CSCF withholds it from the phone (§4.4.2).
func oneIdentity(m *sip.Message) {
	list, err := m.List("P-Asserted-Identity")
	if err != nil {
		m.Del("P-Asserted-Identity")
		return
	}
	var keep []string
	hasSIP, hasTel := false, false
	for _, v := range list {
		n, err := sip.ParseNameAddr(v)
		if err != nil {
			continue
		}
		scheme, _, _ := strings.Cut(n.URI, ":")
		switch strings.ToLower(scheme) {
		case "sip", "sips":
			if !hasSIP {
				hasSIP, keep = true, append(keep, v)
			}
		case "tel":
			if !hasTel {
				hasTel, keep = true, append(keep, v)
			}
		}
	}
	if len(keep) == 0 {
		m.Del("P-Asserted-Identity")
		return
	}
	m.SetList("P-Asserted-Identity", keep)
}

// fromAsIdentity copies From, name and number, to P-Asserted-Identity in a new
// request from a peer that has none (Peer.FromAsIdentity). Local policy: TS
// 24.229 §5.10.6.2 lets the IBCF add the header field; RFC 3325 §5 — one a
// proxy adds holds at most one SIP or SIPS URI and one tel URI.
//
// Only a global number is copied: From is also where a peer says that there is
// no identity to show (TS 23.003 §13.6 anonymous.invalid, §13.7
// unknown.invalid). Privacy is not touched, as in oneIdentity.
//
// Not in a response, where From is our user, nor inside a dialog, where it
// may be the called party's side as we named it.
func fromAsIdentity(m *sip.Message, addPlus int) {
	if !m.IsRequest() || m.Method == "ACK" || m.Method == "CANCEL" || m.Count("P-Asserted-Identity") > 0 {
		return
	}
	if to, err := sip.ParseNameAddr(m.Get("To")); err != nil || to.Tag() != "" {
		return
	}
	from, err := sip.ParseNameAddr(m.Get("From"))
	if err != nil || strings.EqualFold(strings.Trim(from.Display, `" `), "anonymous") { // RFC 3323 §4.1.1.3
		return
	}
	scheme, rest, _ := strings.Cut(from.URI, ":")
	scheme = strings.ToLower(scheme)
	user, host, hasHost := strings.Cut(rest, "@")
	if hasHost != (scheme == "sip" || scheme == "sips") || !hasHost && scheme != "tel" {
		return
	}
	number, params, _ := strings.Cut(user, ";")
	if strings.Contains(strings.ToLower(params), "phone-context") {
		return // RFC 3966 §5.1.5 — a local number
	}
	n := globalNumber(number, addPlus)
	if n == "" {
		return
	}
	id := sip.NameAddr{Display: from.Display, URI: scheme + ":" + n}
	if hasHost {
		id.URI += "@" + host
	}
	m.Add("P-Asserted-Identity", id.String())
}

// privacy is §5.10.8 for what the B2BUA does not already do: "header"
// privacy (Via, Contact, Record-Route) is given by the B2BUA, which sends
// none of the other side's. "user" anonymises From; "id" removes the asserted
// identity (RFC 3325 §7). "none" or no Privacy: nothing (local policy, §5.10.8
// "may"). §4.4.2 — the "id" value stays in Privacy.
func privacy(m *sip.Message) {
	user, id := false, false
	for _, v := range strings.FieldsFunc(m.Get("Privacy"), func(r rune) bool { return r == ';' || r == ',' }) {
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "user":
			user = true
		case "id":
			id = true
		}
	}
	if id {
		m.Del("P-Asserted-Identity")
	}
	if user && m.IsRequest() {
		// RFC 3323 §4.1.1.3 and §5.3; §5.10.8 item 2. On the B leg the From
		// is ours, so the dialog is not affected.
		from, err := sip.ParseNameAddr(m.Get("From"))
		if err == nil {
			tag := from.Tag()
			v := `"Anonymous" <sip:anonymous@anonymous.invalid>`
			if tag != "" {
				v += ";tag=" + tag
			}
			m.Set("From", v)
		}
	}
}

// uriParams removes the "cpc" and "oli" parameters (§4.4.12) and "iotl"
// (§4.4.15) at the boundary, from the Request-URI and the identities.
func uriParams(m *sip.Message) {
	if m.IsRequest() {
		m.RequestURI = withoutParams(m.RequestURI)
	}
	for _, h := range []string{"From", "To", "P-Asserted-Identity"} {
		m.MapHeader(h, func(v string) string {
			n, err := sip.ParseNameAddr(v)
			if err != nil {
				return v
			}
			n.URI = withoutParams(n.URI)
			return n.String()
		})
	}
}

var dropped = map[string]bool{"cpc": true, "oli": true, "iotl": true}

// withoutParams removes those parameters from a tel URI, from the user part
// of a SIP URI (where tel parameters go, RFC 3261 §19.1.6) and from the SIP
// URI's own parameters.
func withoutParams(s string) string {
	u, err := sip.ParseURI(s)
	if err != nil {
		return s
	}
	cut := func(v string) string {
		parts := strings.Split(v, ";")
		out := parts[:1]
		for _, p := range parts[1:] {
			name, _, _ := strings.Cut(p, "=")
			if !dropped[strings.ToLower(name)] {
				out = append(out, p)
			}
		}
		return strings.Join(out, ";")
	}
	if !u.IsSIP() {
		if u.Scheme == "tel" {
			u.Opaque = cut(u.Opaque)
		}
		return u.String()
	}
	u.User = cut(u.User)
	for name := range dropped {
		u.Params.Del(name)
	}
	return u.String()
}

// removeHeaders removes the header fields a peer is configured without.
func removeHeaders(m *sip.Message, names []string) {
	for _, h := range names {
		m.Del(h)
	}
}

// ownHeader reports whether the B2BUA builds a header field itself, so that
// configured screening cannot name it.
func ownHeader(name string) bool {
	switch strings.ToLower(name) {
	case "via", "route", "record-route", "contact", "call-id", "cseq", "from", "to", "max-forwards",
		"content-length", "content-type", "rseq", "rack", "v", "m", "i", "f", "t", "l", "c":
		return true
	}
	return false
}
