package mgcf

import (
	"strings"

	"vectorcore-ims/internal/isup"
	"vectorcore-ims/internal/sip"
)

// TS 23.003 §13.6, §13.7 — identities that name nobody.
const (
	anonymousURI   = "sip:anonymous@anonymous.invalid"
	unavailableURI = "sip:unavailable@unknown.invalid"
)

// global returns the digits after "+" of a URI that holds a global number
// (tel URI, or SIP URI with one as user part), or "". RFC 3966 §5.1.4: visual
// separators are dropped. E.164: at most 15 digits.
func global(uri string) string {
	u, err := sip.ParseURI(uri)
	if err != nil {
		return ""
	}
	s := u.Opaque
	if u.IsSIP() {
		s = u.User
	} else if u.Scheme != "tel" {
		return ""
	}
	s, _, _ = strings.Cut(s, ";")
	s, ok := strings.CutPrefix(s, "+")
	if !ok {
		return ""
	}
	s = strings.Map(func(r rune) rune {
		if strings.ContainsRune("-.()", r) {
			return -1
		}
		return r
	}, s)
	if s == "" || len(s) > 15 || strings.Trim(s, "0123456789") != "" {
		return ""
	}
	return s
}

// telParam is a parameter of a tel URI, or of one in a SIP URI's user part
// (RFC 3261 §19.1.6).
func telParam(uri, name string) string {
	u, err := sip.ParseURI(uri)
	if err != nil {
		return ""
	}
	s := u.Opaque
	if u.IsSIP() {
		s = u.User
	}
	for _, p := range strings.Split(s, ";")[1:] {
		n, v, _ := strings.Cut(p, "=")
		if strings.EqualFold(n, name) {
			return strings.ToLower(v)
		}
	}
	return ""
}

// isupNumber is the address part of TS 29.163 tables 2, 5 and 6: national
// without the country code for a number in our country, else international.
func isupNumber(digits, cc string) isup.Number {
	n := isup.Number{Plan: isup.PlanE164, Nature: isup.NatureInternational, Digits: digits}
	if rest, ok := strings.CutPrefix(digits, cc); ok && rest != "" {
		n.Nature, n.Digits = isup.NatureNational, rest
	}
	return n
}

// globalDigits is TS 29.163 tables 10a, 13 and 14, the other way round, or ""
// for a nature of address whose mapping the tables leave to the operator.
func globalDigits(n isup.Number, cc string) string {
	d := strings.TrimSuffix(n.Digits, "F") // table 10a NOTE 3: ST is discarded
	if d == "" || strings.Trim(d, "0123456789") != "" {
		return ""
	}
	switch n.Nature {
	case isup.NatureNational:
		d = cc + d
	case isup.NatureInternational:
	default:
		// OPEN: "unknown", "subscriber number" and "network-specific number":
		// "the mapping is not specified" (NOTE 2) or is the operator's (NOTE
		// 4, 5). The call is refused rather than guessed.
		return ""
	}
	if len(d) > 15 {
		return ""
	}
	return d
}

// categories is TS 29.163 table C.1.1 and C.2.1 for the codes of Q.763
// §3.11 that are not national. "operator" needs a language and the mobile
// ones are not in Q.763 (12/1999): OPEN, not mapped.
var categories = map[string]byte{"ordinary": isup.CategoryOrdinary, "test": isup.CategoryTest, "payphone": isup.CategoryPayphone}

func categoryOf(cpc string) byte {
	if c, ok := categories[cpc]; ok {
		return c
	}
	return isup.CategoryOrdinary // table C.1.1 NOTE 2
}

func cpcOf(c byte) string {
	for name, v := range categories {
		// "ordinary" is what no parameter means (table C.1.1 NOTE 2).
		if v == c && c != isup.CategoryOrdinary {
			return name
		}
	}
	return ""
}

// caller is who calls, in the terms of both sides.
type caller struct {
	number     string // asserted by a network: E.164 digits, or ""
	restricted bool   // its presentation
	cpc        string
	extra      string // from the From header or the generic number, when it differs
	extraHid   bool
}

func privacy(m *sip.Message) map[string]bool {
	out := map[string]bool{}
	for _, v := range strings.FieldsFunc(m.Get("Privacy"), func(r rune) bool { return r == ';' || r == ',' }) {
		out[strings.ToLower(strings.TrimSpace(v))] = true
	}
	return out
}

// sipCaller reads P-Asserted-Identity, From and Privacy (TS 29.163 tables
// 3, 5 and 6).
func sipCaller(m *sip.Message) caller {
	var c caller
	list, _ := m.List("P-Asserted-Identity")
	for _, v := range list {
		n, err := sip.ParseNameAddr(v)
		if err != nil {
			continue
		}
		if d := global(n.URI); d != "" {
			c.number, c.cpc = d, telParam(n.URI, "cpc")
			break
		}
	}
	p := privacy(m)
	c.restricted = p["id"] || p["header"] // table 5
	if f, err := sip.ParseNameAddr(m.Get("From")); err == nil {
		c.extra, c.extraHid = global(f.URI), p["user"] // table 6
	}
	if c.extra == c.number || c.restricted {
		// Table 3, network option: no generic number. With a restricted
		// asserted number the From number is not passed on either: it is
		// usually the same person's.
		c.extra = ""
	}
	return c
}

// isupCaller fills in what SIP did not say from an IAM (TS 29.163 table 12).
// Q.1912.5 §5.4.2.1.1 — the SIP header has precedence.
func isupCaller(c caller, m *isup.Message, cc string) caller {
	if m == nil {
		return c
	}
	if b, ok := m.Get(isup.CallingPartyNumber); ok && c.number == "" {
		n, err := isup.DecodeNumber(b)
		// Table 12: "with Screening Indicator = UPVP or NP".
		if err == nil && !n.Flag && n.Presentation != isup.AddressNotAvailable &&
			(n.Screening == isup.UserPassed || n.Screening == isup.NetworkProvided) {
			c.number = globalDigits(n, cc)
			c.restricted = c.restricted || n.Presentation == isup.PresentationRestricted
		}
	}
	if b, ok := m.Get(isup.CallingPartysCategory); ok && len(b) == 1 && c.cpc == "" {
		c.cpc = cpcOf(b[0])
	}
	if b, ok := m.Get(isup.GenericNumber); ok && c.extra == "" {
		q, n, err := isup.DecodeGeneric(b)
		if err == nil && q == isup.AdditionalCalling && !n.Flag {
			c.extra, c.extraHid = globalDigits(n, cc), n.Presentation == isup.PresentationRestricted
		}
	}
	if c.extra == c.number || c.restricted {
		c.extra = ""
	}
	return c
}

// setCaller writes table 12 to a request: uri makes a URI of a number.
func (c caller) set(m *sip.Message, uri func(digits string) string) {
	m.Del("P-Asserted-Identity")
	m.Del("Privacy")
	from := unavailableURI
	switch {
	case c.extra != "" && c.extraHid:
		from = anonymousURI
	case c.extra != "":
		from = uri(c.extra)
	case c.number != "" && !c.restricted:
		from = uri(c.number)
	}
	if c.number != "" {
		m.Add("P-Asserted-Identity", "<"+uri(c.number)+">")
		if c.restricted {
			m.Add("Privacy", "id") // table 16
		}
	}
	setURI(m, "From", from)
}

// setURI replaces the URI of From or To and drops the display name; the tag
// stays.
func setURI(m *sip.Message, name, uri string) {
	tag := ""
	if n, err := sip.ParseNameAddr(m.Get(name)); err == nil && n.Tag() != "" {
		tag = ";tag=" + n.Tag()
	}
	m.Set(name, "<"+uri+">"+tag)
}

// iam is TS 29.163 §7.2.3.1.2: the IAM for an INVITE from the IMS.
func iam(called string, c caller, set *Settings, t *Trunk, maxForwards int) (*isup.Message, error) {
	m := &isup.Message{Type: isup.IAM}
	// §7.2.3.1.2.2 — no satellite, no continuity check, outgoing echo
	// control device included (speech). TS 29.235 §7.2.3 NOTE 3: the
	// continuity check indicator "is of no significance".
	m.Add(isup.NatureOfConnectionIndicators, isup.Connection{EchoControl: true}.Encode())
	// §7.2.3.1.2.3 — interworking encountered, ISUP not all the way and not
	// required all the way (01), originating access not ISDN.
	// OPEN: bit A (national/international call) is not in that clause: 0.
	m.Add(isup.ForwardCallIndicators, isup.ForwardCall{Interworking: true, Preference: 1}.Encode())
	m.Add(isup.CallingPartysCategory, []byte{categoryOf(c.cpc)})
	if t.Variant == isup.ANSI {
		// OPEN: T1.113 is not available. As in our Yate captures (circuit
		// mode, 64 kbit/s, G.711 mu-law) but 3.1 kHz audio, as below.
		m.Add(isup.UserServiceInformation, []byte{0x90, 0x90, 0xA2})
	} else {
		// §7.2.3.1.2.5 — "If the I-MGCF transcodes, it shall select ... 3.1
		// kHz audio"; with G.711 unchanged, table 2a allows it too.
		m.Add(isup.TransmissionMediumRequirement, []byte{isup.MediumAudio})
	}
	n := isupNumber(called, set.CountryCode)
	n.Flag = true // INN: routing to internal network number not allowed (table 2)
	b, err := n.Encode()
	if err != nil {
		return nil, err
	}
	m.Add(isup.CalledPartyNumber, b)
	if c.number != "" {
		n := isupNumber(c.number, set.CountryCode)
		n.Screening = isup.NetworkProvided // table 5
		if c.restricted {
			n.Presentation = isup.PresentationRestricted
		}
		if b, err = n.Encode(); err != nil {
			return nil, err
		}
		m.Add(isup.CallingPartyNumber, b)
	}
	if t.HopFactor > 0 {
		// Table 7: the integer part of Max-Forwards / factor. Q.763 §3.80:
		// five bits.
		m.Add(isup.HopCounter, []byte{byte(min(maxForwards/t.HopFactor, 31))})
	}
	if c.extra != "" && t.Variant == isup.ITU {
		// Table 6. OPEN: the ANSI generic address has other qualifiers.
		n := isupNumber(c.extra, set.CountryCode)
		if c.extraHid {
			n.Presentation = isup.PresentationRestricted
		}
		if b, err = isup.EncodeGeneric(isup.AdditionalCalling, n); err != nil {
			return nil, err
		}
		m.Add(isup.GenericNumber, b)
	}
	return m, nil
}

// backward is TS 29.163 §7.2.3.2.5.1: charge, interworking encountered, echo
// control device included; all else 0.
func backward(status uint8) []byte {
	return isup.BackwardCall{Charge: 2, CalledStatus: status, Interworking: true, EchoControl: true}.Encode()
}

func acm(status uint8, inBand bool) *isup.Message {
	m := &isup.Message{Type: isup.ACM}
	m.Add(isup.BackwardCallIndicators, backward(status))
	if inBand {
		m.Add(isup.OptionalBackwardCallIndicators, []byte{1}) // §7.2.3.2.5.2, bit A
	}
	return m
}

func cpg(event byte, inBand bool) *isup.Message {
	m := &isup.Message{Type: isup.CPG}
	m.Add(isup.EventInformation, []byte{event})
	if inBand {
		m.Add(isup.OptionalBackwardCallIndicators, []byte{1}) // §7.2.3.2.7.5
	}
	return m
}

// heardInBand reports whether an ACM or CPG makes the MGCF authorise early
// media in a 183: TS 29.163 tables 7.2.3.1.4A.1 and 7.2.3.1.4A.2, where every
// value of the backward call indicators is in the tables.
func heardInBand(m *isup.Message) bool {
	if m == nil {
		return false
	}
	switch m.Type {
	case isup.ACM:
		return true
	case isup.CPG:
		e, _ := m.Get(isup.EventInformation)
		if len(e) != 1 {
			return false
		}
		if e[0]&0x7F == isup.EventInBand {
			return true
		}
		o, _ := m.Get(isup.OptionalBackwardCallIndicators)
		_, bci := m.Get(isup.BackwardCallIndicators)
		return e[0]&0x7F == isup.EventProgress && (bci || len(o) == 1 && o[0]&1 != 0)
	}
	return false
}
