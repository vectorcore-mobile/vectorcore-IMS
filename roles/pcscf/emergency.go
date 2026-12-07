package pcscf

import (
	"errors"
	"fmt"
	"html"
	"regexp"
	"slices"
	"strings"
	"time"

	"vectorcore-ims/internal/proxy"
	"vectorcore-ims/internal/sip"
)

// Emergency holds the operator's emergency settings (TS 24.229 §5.2.10).
//
// Built: requests from registered phones (§5.2.10.3, §5.2.10.4) sent straight
// to an E-CSCF (§5.2.10.4 1B), the 380 answer of §5.2.10.5, and, when
// Unregistered is set, emergency requests from phones that are not registered
// (§5.2.10.2, §5.2.10.2A).
//
// OPEN: §5.2.10.2 5) — EPS-level identities (IMSI, IMEI, MSISDN) from the
// PCRF for phones that are not registered. Not built.
//
// OPEN: §5.2.10.4 1A — operator policy that sends emergency requests through
// the S-CSCF, with the E-CSCF as the last Route. Not built.
//
// OPEN: §5.2.10.4 0A) — the phone's location and whether it is roaming (annex
// E/L). Not built: every phone is treated as at home and not roaming, so 0A) b)
// II) applies and the request goes on.
//
// OPEN: §5.2.10.3 2) and §5.2.10.4 2) — a GRUU in the Contact is not saved, so
// a target refresh to that GRUU cannot be routed.
type Emergency struct {
	Enabled bool
	// Unregistered lets phones that are not registered make emergency
	// requests (§5.2.10.1: networks where registration is not required).
	// Otherwise they are discarded like every request from an unknown
	// address (NOTE 1 of §5.2.10.1).
	Unregistered bool
	// GuestLimit is the longest call of a phone that is not registered. A
	// registered phone's calls end with its registration; a guest has none, so
	// a call it never ends would stay. Local policy (operator, 2026-12-05).
	GuestLimit time.Duration
	// Numbers maps each emergency number to its service URN: the local list and
	// the roaming partners' list of §5.2.10.1 together. §5.2.10.4 associates all
	// lists when the country cannot be told, and it cannot be here.
	Numbers map[string]string
	URNs    []string // emergency service URNs that resolve here, lower case
	ECSCF   []string // E-CSCF URIs, tried in order
	// ResourcePriority is added when the network uses it (RFC 7135), or "".
	ResourcePriority string
	RxNoAnswer       string // continue or reject an emergency call with no PCRF decision
	N5NoAnswer       string // the same with no PCF decision
	Reason           string // <reason> of the 380 (§5.2.10.5 IV) a) ii))
	Action           string // <action> of the 380, or ""
	Contact          bool   // a Contact with the service URN in the 380 (§5.2.10.5 III) c))
}

const (
	urnPrefix        = "urn:service:"
	actionEmergency  = "emergency-registration" // TS 24.229 table 7.6.3
	contentType3GPP  = "application/3gpp-ims+xml"
	reasonAlternativ = "Alternative Service"
)

// RFC 7135 §4.1 — the esnet namespace has the values 0 to 4.
var esnetValue = regexp.MustCompile(`^esnet\.[0-4]$`)

// Validate reports every problem at once.
func (e Emergency) Validate() error {
	var errs []error
	bad := func(cond bool, text string) {
		if cond {
			errs = append(errs, errors.New(text))
		}
	}
	bad(len(e.URNs) == 0, "emergency.urns needs at least one URN")
	for _, u := range e.URNs {
		// RFC 5031 §3 — every emergency service URN starts with urn:service:sos.
		bad(u != urnPrefix+"sos" && !strings.HasPrefix(u, urnPrefix+"sos."), "emergency.urns: "+u+" is not an emergency service URN (urn:service:sos...)")
	}
	for n, u := range e.Numbers {
		bad(n == "" || strings.Trim(n, "0123456789*#") != "", "emergency.numbers: "+n+" is not a number")
		bad(!slices.Contains(e.URNs, u), "emergency.numbers: "+u+" is not in emergency.urns")
	}
	bad(e.Reason == "", "emergency.reject.reason is required")
	bad(e.Unregistered && !e.Enabled, "emergency.unregistered needs emergency.enabled")
	bad(e.Unregistered && e.GuestLimit <= 0, "emergency.guest_call_limit must be positive when emergency.unregistered is true")
	bad(e.Action != "" && e.Action != actionEmergency, "emergency.reject.action must be empty or emergency-registration")
	if !e.Enabled {
		return errors.Join(errs...)
	}
	bad(len(e.ECSCF) == 0, "emergency.ecscf needs at least one URI")
	for _, v := range e.ECSCF {
		u, err := sip.ParseURI(v)
		_, lr := u.Params.Get("lr")
		bad(err != nil || u.Scheme != "sip" || u.Host == "" || !lr, "emergency.ecscf: "+v+" must be a sip: URI with lr")
	}
	bad(e.ResourcePriority != "" && !esnetValue.MatchString(e.ResourcePriority), "emergency.resource_priority must be empty or esnet.0 to esnet.4")
	bad(e.RxNoAnswer != rxReject && e.RxNoAnswer != rxContinue, "emergency.rx_no_answer must be reject or continue")
	bad(e.N5NoAnswer != rxReject && e.N5NoAnswer != rxContinue, "emergency.n5_no_answer must be reject or continue")
	return errors.Join(errs...)
}

// match looks for an emergency service identifier in a Request-URI and returns
// the service URN to use. strip allows §5.2.10.2/§5.2.10.3: an unknown
// urn:service:sos URN loses its right-most service identifier until it is known.
//
// OPEN: §5.2.10.4 does not offer that for phones with a normal registration;
// there an unknown sos URN is not an emergency identifier.
//
// OPEN: §5.2.10 does not say how to read a number. Here it is the user part of a
// sip: URI or the number of a tel: URI, without parameters (phone-context) and
// visual separators (RFC 3966 §3). A "+" stays: +112 is not 112.
func (e Emergency) match(ruri string, strip bool) (string, bool) {
	u, err := sip.ParseURI(ruri)
	if err != nil {
		return "", false
	}
	var number string
	switch u.Scheme {
	case "urn":
		v := strings.ToLower(ruri) // RFC 5031 §3: labels are case-insensitive
		for {
			if slices.Contains(e.URNs, v) {
				return v, true
			}
			if !strip || !strings.HasPrefix(v, urnPrefix+"sos.") {
				return "", false
			}
			v = v[:strings.LastIndexByte(v, '.')]
		}
	case "tel":
		number, _, _ = strings.Cut(u.Opaque, ";")
	case "sip", "sips":
		number, _, _ = strings.Cut(u.User, ";")
	default:
		return "", false
	}
	number = strings.Map(func(r rune) rune {
		if strings.ContainsRune("-.()", r) { // RFC 3966 §3 visual-separator
			return -1
		}
		return r
	}, number)
	urn, ok := e.Numbers[number]
	return urn, ok
}

// service is the URN without "urn:service:", for Service-URN (TS 29.214 A.1).
func service(urn string) string { return strings.TrimPrefix(urn, urnPrefix) }

// emergencyRoute sends to the E-CSCFs: every E-CSCF is a hop with its own
// Route list. §5.2.10.4 1B) b) removes the phone's Route list first (keep
// false); §5.2.10.2 2) puts the E-CSCF on top of it (keep true).
//
// OPEN: §5.2.10.2 2) says only "include a topmost Route header field". The
// phone's other entries are kept under it; a phone that is not registered has
// no Service-Route, so there are rarely any.
func (p *PCSCF) emergencyRoute(m *sip.Message, dec proxy.Decision, keep bool) proxy.Decision {
	if dec.Reject != 0 {
		return dec
	}
	var rest []string
	if keep {
		rest, _ = m.List("Route")
	}
	m.Del("Route")
	for _, v := range p.cfg().Emergency.ECSCF {
		u, _ := sip.ParseURI(v) // checked by Validate
		for _, h := range p.resolve(u) {
			h.Route = append([]string{"<" + v + ">"}, rest...)
			dec.Hops = append(dec.Hops, h)
		}
	}
	// §5.2.10.4 — no answer or 480 from an E-CSCF: the next one.
	//
	// OPEN: the first paragraph lists only 480; the third also counts a 3xx as a
	// failed E-CSCF, and §5.2.10.2 tries the next one on a 3xx. A 3xx is treated
	// like a 480 here.
	dec.TryNext = func(code int) bool { return code == 480 || code >= 300 && code < 400 }
	return dec
}

// emergencyAnswers turns a failure into the 380 of §5.2.10.5 when §5.2.10.4
// asks for it: no answer, 3xx or 480 from the last E-CSCF; or any other 4xx-6xx
// when the phone did not send a service URN (RFC 5031).
//
// OPEN: a 487 follows the phone's own CANCEL (RFC 3261 §9.2). The text would make
// it a 380 too when the phone sent a number; it is passed on unchanged here.
func (p *PCSCF) emergencyAnswers(reg *registration, urn string, phoneSentURN bool) func(r *sip.Message, local bool) {
	return func(r *sip.Message, local bool) {
		c := r.StatusCode
		failed := local && c >= 400 || c >= 300 && c < 400 || c == 480 || c == 408
		if failed || c >= 400 && c != 487 && !phoneSentURN {
			p.alternative(r, reg, urn)
		}
	}
}

// alternative makes r the 380 (Alternative Service) of §5.2.10.5.
func (p *PCSCF) alternative(r *sip.Message, reg *registration, urn string) {
	e := p.cfg().Emergency
	r.StatusCode, r.Reason = 380, reasonAlternativ
	var keep []sip.Header
	for _, h := range r.Headers {
		switch strings.ToLower(h.Name) {
		case "via", "from", "to", "call-id", "cseq":
			keep = append(keep, h)
		}
	}
	r.Headers = keep
	// III) b) — the SIP URI of the P-CSCF in the Path of this registration.
	r.Add("P-Asserted-Identity", "<"+p.pathURI(reg.token)+">")
	if e.Contact && urn != "" {
		r.Add("Contact", "<"+urn+">") // III) c)
	}
	// II) — version 1 of the schema is assumed and sent (table 7.6.1).
	body := `<?xml version="1.0" encoding="UTF-8"?>` + "\n" +
		`<ims-3gpp version="1"><alternative-service><type>emergency</type><reason>` + html.EscapeString(e.Reason) + `</reason>`
	if e.Action != "" {
		body += "<action>" + e.Action + "</action>" // §7.6.3 item 3: the third child
	}
	body += "</alternative-service></ims-3gpp>\n"
	r.Add("Content-Type", contentType3GPP) // III) a)
	r.Body = []byte(body)
}

// secondIdentity is §5.2.10.4 1C): next to a SIP URI goes the first tel URI of
// the registered identities, and next to a tel URI the first SIP URI.
//
// OPEN: §5.2.6.3.1 "privileged sender" and "alternative identity" are not built;
// every phone is treated as a sender that is not privileged.
func secondIdentity(m *sip.Message, ids []sip.NameAddr) {
	got, _ := m.List("P-Asserted-Identity")
	if len(got) != 1 {
		return
	}
	want := "tel:"
	if a, err := sip.ParseNameAddr(got[0]); err == nil && strings.HasPrefix(a.URI, "tel:") {
		want = "sip:"
	}
	for _, id := range ids {
		if strings.HasPrefix(id.URI, want) {
			id.Params = nil
			m.Add("P-Asserted-Identity", id.String())
			return
		}
	}
}

// priority adds our Resource-Priority value (§5.2.10.4 3)). Values in the esnet
// namespace from the phone are removed: the phone is not trusted to set them.
func (p *PCSCF) priority(m *sip.Message) {
	v := p.cfg().Emergency.ResourcePriority
	if v == "" {
		return
	}
	list, _ := m.List("Resource-Priority")
	m.Del("Resource-Priority")
	for _, x := range list {
		if !strings.HasPrefix(strings.ToLower(x), "esnet.") {
			m.Add("Resource-Priority", x)
		}
	}
	m.Add("Resource-Priority", v)
}

// pathURI is our URI in the Path of a registration (§5.2.2.1 1)).
func (p *PCSCF) pathURI(token string) string {
	return fmt.Sprintf("sip:%s@%s:%d;lr;ob", token, p.cfg().Host, p.cfg().Addr.Port())
}

// limitGuest ends a guest's call after Emergency.GuestLimit, with the release
// steps of TS 24.229 §5.2.8.1.1 and §5.2.8.1.2 (not one of their triggers: local
// policy).
//
// OPEN: §5.2.8.1.2 gives Reason values only for its own triggers; release uses
// "SIP;cause=503" here too.
func (p *PCSCF) limitGuest(d *dialog) {
	d.limit = time.AfterFunc(p.cfg().Emergency.GuestLimit, func() {
		p.store.mu.Lock()
		gone := d.removed
		p.store.mu.Unlock()
		if gone {
			return
		}
		p.log.Warn("emergency call from an unregistered phone reached its time limit", "call_id", d.callID, "limit", p.cfg().Emergency.GuestLimit)
		p.release(d)
	})
}
