// Package lrf is the Location Retrieval Function (TS 23.167 §6.2.3; SIP
// procedures TS 24.229 §5.12): a redirect server that the E-CSCF asks about
// each emergency request (§5.11.3). It answers 300 with the PSAPs to use and,
// by value, the caller's location from the GMLC.
//
// Built for the lab (operator decision 2026-12-12; no 911 service provider).
// Not built:
//   - OPEN: §5.12.2 item 4 — a reference identifier (ESQK) and the dialog
//     subscriptions of §5.12.3 that keep its state. Optional; NOTE 2: not
//     needed without the Le interface to the PSAP.
//   - OPEN: §5.12.2 item 5, item 6 a) — location by reference (RFC 4483
//     message/external-body, HELD). Only by value is sent.
//   - OPEN: §5.12.2 item 2A, NOTE 1 — choosing PSAPs by location; they come
//     from the service URN only (routes).
//   - OPEN: TS 23.167 §6.2.3 — location for Wi-Fi calls from the HSS (Sh).
//   - OPEN: §5.12.1 "logme" and Response-Source.
package lrf

import (
	"context"
	"crypto/rand"
	"log/slog"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"vectorcore-ims/internal/multipart"
	"vectorcore-ims/internal/proxy"
	"vectorcore-ims/internal/sip"
)

// LRF answers emergency requests from the E-CSCF.
type LRF struct {
	set  atomic.Pointer[Settings]
	log  *slog.Logger
	http *http.Client
	// locate asks the GMLC; tests replace it.
	locate func(ctx context.Context, g GMLC, msisdn string) (Position, error)
}

// New makes an LRF.
func New(s Settings, log *slog.Logger) (*LRF, error) {
	l := &LRF{log: log, http: &http.Client{}}
	l.locate = func(ctx context.Context, g GMLC, msisdn string) (Position, error) {
		return locate(ctx, l.http, g, msisdn)
	}
	if err := l.Apply(s); err != nil {
		return nil, err
	}
	return l, nil
}

// Apply puts new settings in use.
func (l *LRF) Apply(s Settings) error {
	if err := s.Validate(); err != nil {
		return err
	}
	l.set.Store(&s)
	return nil
}

// ApplyConfig puts the settings of a re-read file in use.
func (l *LRF) ApplyConfig(c *Config) error {
	s, err := c.Settings()
	if err != nil {
		return err
	}
	return l.Apply(s)
}

func (l *LRF) cfg() *Settings { return l.set.Load() }

// Local reports whether a URI names us (proxy.Router).
func (l *LRF) Local(u sip.URI) bool {
	s := l.cfg()
	if !u.IsSIP() || (u.Port != 0 && u.Port != int(s.Addr.Port())) {
		return false
	}
	if a, err := netip.ParseAddr(u.Host); err == nil {
		return a.Unmap() == s.Addr.Addr().Unmap()
	}
	return strings.EqualFold(u.Host, s.Host)
}

func (l *LRF) trusted(a netip.Addr) bool {
	for _, p := range l.cfg().Trusted {
		if p.Contains(a.Unmap()) {
			return true
		}
	}
	return false
}

// Route answers every request (proxy.Router): the proxy layer only sends the
// answer and keeps the transaction.
func (l *LRF) Route(req *proxy.Request) proxy.Decision {
	m := req.Msg
	callID := m.Get("Call-ID")
	if !l.trusted(req.Src.Remote.Addr()) {
		// Only the E-CSCF asks (TS 23.167 Ml).
		l.log.Warn("request refused: untrusted source", "remote", req.Src.Remote, "call_id", callID)
		return proxy.Decision{Reject: 403, Why: "untrusted source"}
	}
	if to, err := sip.ParseNameAddr(m.Get("To")); err == nil && to.Tag() != "" {
		// A redirect server holds no dialogs (RFC 3261 §12.2.2).
		return proxy.Decision{Reject: 481, Why: "no dialog"}
	}
	s := l.cfg()
	// §5.12.2 — every initial request for a dialog and standalone request:
	// 300 (item 1), the PSAPs in Contact (item 2).
	urn := strings.ToLower(m.RequestURI)
	if !isSOS(urn) {
		// NOTE 1: selection is "outside the scope"; an emergency number in
		// place of a URN is taken as urn:service:sos.
		urn = urnSOS
	}
	psaps := s.psaps(urn)
	fields := l.location(m, s)
	var contacts []string
	for i, p := range psaps {
		u, _ := sip.ParseURI(p) // checked by Validate
		u.SetHeaderFields(fields)
		// RFC 3261 §20.10 — q orders them; the first is 1.0.
		contacts = append(contacts, "<"+u.String()+">;q="+strconv.FormatFloat(1-float64(i)/10, 'f', 1, 64))
	}
	pcv := chargingVector(m.Get("P-Charging-Vector"), s.IOI)
	l.log.Info("redirect", "urn", urn, "psap", psaps[0], "location", len(fields) > 0, "call_id", callID)
	return proxy.Decision{Reject: 300, Why: "redirect", OnResponse: func(r *sip.Message, local bool) {
		if !local || r.StatusCode != 300 {
			return
		}
		for _, c := range contacts {
			r.Add("Contact", c)
		}
		if pcv != "" {
			r.Set("P-Charging-Vector", pcv)
		}
	}}
}

// psaps returns the route of a URN, or of the nearest URN above it
// (RFC 5031 §3: sub-services refine the service above them).
func (s *Settings) psaps(urn string) []string {
	for {
		if p, ok := s.Routes[urn]; ok {
			return p
		}
		i := strings.LastIndexByte(urn, '.')
		if i < 0 {
			return s.Routes[urnSOS]
		}
		urn = urn[:i]
	}
}

// chargingVector is §5.12.2 item 3: the received icid-value and orig-ioi,
// and our type 3 term-ioi. Without an icid-value there is none to send
// (RFC 7315 §5.6: icid-value is required).
func chargingVector(received, ioi string) string {
	icid, orig := pcvParam(received, "icid-value"), pcvParam(received, "orig-ioi")
	if icid == "" {
		return ""
	}
	v := "icid-value=" + icid
	if orig != "" {
		v += ";orig-ioi=" + orig
	}
	return v + ";term-ioi=" + ioi
}

func pcvParam(v, name string) string {
	for _, p := range strings.Split(v, ";") {
		n, val, _ := strings.Cut(strings.TrimSpace(p), "=")
		if strings.EqualFold(n, name) {
			return strings.Trim(val, `"`)
		}
	}
	return ""
}

// location asks the GMLC and returns the Contact URI header fields of
// §5.12.2 item 6 b) (location by value), or nil: location not asked for, or
// none found. The request then goes on with its own location only.
func (l *LRF) location(m *sip.Message, s *Settings) []sip.URIHeader {
	if !s.Locate {
		return nil
	}
	callID := m.Get("Call-ID")
	geo, _ := m.List("Geolocation")
	if len(geo) > 0 && !s.AddWhenPresent {
		// RFC 6442 §4.1 — "A SIP intermediary SHOULD NOT add location to a
		// SIP request that already contains location."
		l.log.Info("caller's location present; network location not added", "call_id", callID)
		return nil
	}
	msisdn, entity := callerNumber(m)
	if msisdn == "" {
		l.log.Warn("no telephone number in P-Asserted-Identity; no network location", "call_id", callID)
		return nil
	}
	start := time.Now()
	pos, err := l.locate(context.Background(), s.GMLC, msisdn)
	took := time.Since(start).Round(time.Millisecond)
	if err != nil {
		l.log.Warn("no location from the GMLC", "number", mask(msisdn), "err", err, "took", took, "call_id", callID)
		return nil
	}
	l.log.Info("location from the GMLC", "number", mask(msisdn), "radius_m", pos.Radius, "took", took, "call_id", callID)
	l.log.Debug("location", "lat", pos.Lat, "lon", pos.Lon, "call_id", callID)
	cid := "lrf-" + strings.ToLower(rand.Text()) + "@" + s.Host
	body, ctype := withPart(m, pidfLO(entity, instanceURN(m), pos), cid)
	// RFC 6442 §4.1 — "A SIP intermediary that adds a locationValue MUST
	// position the new locationValue as the last locationValue".
	geo = append(geo, "<cid:"+cid+">")
	// §5.12.2 item 6 b) i-iv.
	return []sip.URIHeader{
		{Name: "Geolocation-Routing", Value: "yes"},
		{Name: "Geolocation", Value: strings.Join(geo, ", ")},
		{Name: "body", Value: string(body)},
		{Name: "Content-Type", Value: ctype},
	}
}

// callerNumber returns the caller's number from P-Asserted-Identity (a tel
// URI, or a SIP URI with user=phone; global numbers only, RFC 3966 §5.1.4)
// as the digits the GMLC takes for an MSISDN, and that identity's URI.
func callerNumber(m *sip.Message) (msisdn, uri string) {
	values, _ := m.List("P-Asserted-Identity")
	for _, v := range values {
		n, err := sip.ParseNameAddr(v)
		if err != nil {
			continue
		}
		u, err := sip.ParseURI(n.URI)
		if err != nil {
			continue
		}
		var number string
		switch {
		case u.Scheme == "tel":
			number, _, _ = strings.Cut(u.Opaque, ";")
		case u.IsSIP():
			if p, _ := u.Params.Get("user"); p == "phone" {
				number, _, _ = strings.Cut(u.User, ";")
			}
		}
		if !strings.HasPrefix(number, "+") {
			continue
		}
		// RFC 3966 §5.1.1 — visual separators are not part of the number.
		digits := strings.Map(func(r rune) rune {
			if strings.ContainsRune("-.()", r) {
				return -1
			}
			return r
		}, number[1:])
		if digits != "" && len(digits) <= 15 && strings.Trim(digits, "0123456789") == "" {
			return digits, n.URI
		}
	}
	return "", ""
}

// instanceURN is the phone's +sip.instance URN from Contact (RFC 5626 §4.1),
// or "".
func instanceURN(m *sip.Message) string {
	n, err := sip.ParseNameAddr(m.Get("Contact"))
	if err != nil {
		return ""
	}
	v, _ := n.Params.Get("+sip.instance")
	v = strings.Trim(v, `"<>`)
	if !strings.HasPrefix(strings.ToLower(v), "urn:") {
		return ""
	}
	return v
}

// withPart is §5.12.2 item 6 b) iii: a multipart/mixed body with "the MIME
// body from the received request" and the PIDF-LO. A received multipart body
// gives its parts, so the result is flat rather than nested.
// OPEN: the clause does not say whether a received multipart body is kept
// as one nested part or its parts copied; flat is what our PSAP test tool
// sent to the lab PSAP (temp/psap-test, 2026-12-09).
func withPart(m *sip.Message, pidf []byte, cid string) ([]byte, string) {
	boundary := "lrf-" + strings.ToLower(rand.Text())
	var b strings.Builder
	part := func(headers []string, content []byte) {
		b.WriteString("--" + boundary + "\r\n")
		for _, h := range headers {
			b.WriteString(h + "\r\n")
		}
		b.WriteString("\r\n")
		b.Write(content)
		// RFC 2046 §5.1.1 — the CRLF before a boundary belongs to the
		// boundary, so a part that ends in CRLF keeps it.
		b.WriteString("\r\n")
	}
	ct := m.Get("Content-Type")
	switch {
	case len(m.Body) == 0:
	case multipart.IsMultipart(ct):
		if body, err := multipart.Parse(ct, m.Body); err == nil && body.Subtype == "mixed" {
			for _, p := range body.Parts {
				var h []string
				for _, name := range []string{"content-type", "content-id", "content-disposition", "content-transfer-encoding"} {
					if v, ok := p.Header[name]; ok {
						h = append(h, canonical(name)+": "+v)
					}
				}
				part(h, p.Content)
			}
			break
		}
		part([]string{"Content-Type: " + ct}, m.Body)
	default:
		part([]string{"Content-Type: " + ct}, m.Body)
	}
	// RFC 6442 §4.1 — the location part named by a cid: URI (RFC 2392).
	// Content-Disposition as our PSAP test tool sent it to the lab PSAP.
	part([]string{"Content-Type: application/pidf+xml", "Content-ID: <" + cid + ">",
		"Content-Disposition: render;handling=optional"}, pidf)
	b.WriteString("--" + boundary + "--\r\n")
	return []byte(b.String()), "multipart/mixed;boundary=" + boundary
}

func canonical(name string) string {
	parts := strings.Split(name, "-")
	for i, p := range parts {
		if p == "id" {
			parts[i] = "ID"
		} else if p != "" {
			parts[i] = strings.ToUpper(p[:1]) + p[1:]
		}
	}
	return strings.Join(parts, "-")
}

// mask keeps the last four digits of a number for the log.
func mask(n string) string {
	if len(n) <= 4 {
		return "****"
	}
	return strings.Repeat("*", len(n)-4) + n[len(n)-4:]
}
