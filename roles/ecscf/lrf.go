package ecscf

import (
	"strings"

	"vectorcore-ims/internal/proxy"
	"vectorcore-ims/internal/sip"
)

// LRFEnabled reports emergency.lrf.enabled.
func (e *ECSCF) LRFEnabled() bool { return e.cfg().LRF.Enabled }

// lrfFirst is TS 24.229 §5.11.3: the request goes to the LRF first, with the
// Request-URI as it is. The PSAPs of its 3xx are tried, then those of d, the
// decision from local configuration ("a default URI value configured in the
// E-CSCF"). No 3xx within emergency.lrf.timeout, or any other answer: d at
// once (operator decision 2026-12-12: §5.11.3 names only the timeout, but
// waiting it out after a 4xx-6xx gains nothing).
//
// The LRF is asked as a stage of its own: only its hops are in the decision
// whose Recover gets the 3xx, so a 3xx from the LRF is not mistaken for one
// from a PSAP (those are handled by redirect).
//
// OPEN: §5.11.3 item 2 — step 11 of §5.11.2 (the non-dialable callback
// number) comes first; it is not built (see the package comment).
func (e *ECSCF) lrfFirst(m *sip.Message, d proxy.Decision, rest []string, pcv string) proxy.Decision {
	cfg := e.cfg()
	u, _ := sip.ParseURI(cfg.LRF.URI) // checked by Validate
	route := append([]string{"<" + cfg.LRF.URI + ">"}, rest...)
	// §5.11.3 item 1 — a type 3 "orig-ioi" of our network, no "term-ioi".
	edit := func(x *sip.Message) {
		x.Set("P-Charging-Vector", withoutParams(pcv, "orig-ioi", "term-ioi")+";orig-ioi="+cfg.IOI)
	}
	var hops []proxy.Hop
	for _, a := range e.resolve(u) {
		// Timeout, not Wait: the LRF's 100 Trying must not stop the clock,
		// as §5.11.3 waits for a 3xx.
		h := proxy.Hop{Timers: cfg.Timers, Route: route, Edit: edit, Timeout: cfg.LRF.Timeout}
		h.Dest.Network, h.Dest.Addr = a.Network, a.Addr
		hops = append(hops, h)
	}
	callID := m.Get("Call-ID")
	if len(hops) == 0 {
		e.LRFFallbacks.Add(1)
		e.log.Warn("LRF address not found; default routes used", "lrf", cfg.LRF.URI, "call_id", callID)
		return d
	}
	e.LRFQueries.Add(1)
	orig := m.Clone()
	q := d
	q.Hops = hops
	q.TryNext = func(int) bool { return false } // every final answer goes to Recover
	q.Recover = func(last *sip.Message, _ bool) (*sip.Message, proxy.Decision, bool) {
		if last != nil && last.StatusCode >= 300 && last.StatusCode < 400 {
			if hops := e.fromLRF(last, rest, callID); len(hops) > 0 {
				e.LRFRedirects.Add(1)
				next := d
				next.Hops = append(hops, d.Hops...)
				return orig.Clone(), next, true
			}
		}
		e.LRFFallbacks.Add(1)
		code := 0
		if last != nil {
			code = last.StatusCode
		}
		e.log.Warn("no PSAP from the LRF; default routes used", "code", code, "call_id", callID)
		return orig.Clone(), d, true
	}
	return q
}

// fromLRF turns the Contacts of an LRF's 3xx into hops, highest q first
// (§5.11.3: "select a Contact header field URI ... according to RFC 3261").
// Each goes on top of the Route list with the Request-URI kept (§5.11.3 a),
// step 6 a) of §5.11.2), with the PSAP changes of steps 2 and 3, and the
// header fields of its URI applied as §5.11.3 c) and f) allow.
//
// OPEN: §5.11.3 b) — a tel URI Contact (a PSAP in the phone network) needs a
// BGCF, which the 3xx does not give; such Contacts are skipped.
// OPEN: a SIP Contact without lr would be strict routing (RFC 3261 §16.12);
// such Contacts are skipped rather than given lr.
func (e *ECSCF) fromLRF(r *sip.Message, rest []string, callID string) []proxy.Hop {
	cfg := e.cfg()
	var hops []proxy.Hop
	for _, u := range contactsByQ(r) {
		_, lr := u.Params.Get("lr")
		if !u.IsSIP() || !lr {
			e.log.Warn("LRF Contact skipped: not a sip: URI with lr", "contact", u.String(), "call_id", callID)
			continue
		}
		fields, err := u.HeaderFields()
		if err != nil {
			e.log.Warn("LRF Contact skipped: bad header fields", "err", err, "call_id", callID)
			continue
		}
		u.Headers = ""
		route := append([]string{"<" + u.String() + ">"}, rest...)
		edit := func(x *sip.Message) {
			toPSAPEdit(x)
			e.applyLRF(x, fields)
		}
		for _, a := range e.resolve(u) {
			h := proxy.Hop{Timers: cfg.Timers, Route: route, Edit: edit, Wait: cfg.PSAPTimeout}
			h.Dest.Network, h.Dest.Addr = a.Network, a.Addr
			hops = append(hops, h)
		}
	}
	return hops
}

// applyLRF applies the header fields of the selected Contact URI (RFC 3261
// §19.1.5), only those §5.11.3 names; others are left out ("subject to
// operator policy", f)).
func (e *ECSCF) applyLRF(m *sip.Message, fields []sip.URIHeader) {
	get := func(name string) []string {
		var out []string
		for _, f := range fields {
			if strings.EqualFold(f.Name, name) {
				out = append(out, f.Value)
			}
		}
		return out
	}
	set := func(name string, values []string) {
		m.Del(name)
		for _, v := range values {
			m.Add(name, v)
		}
	}
	// c) — a reference number from the LRF in place of P-Asserted-Identity.
	// The user's privacy request is not honoured: US policy (operator
	// decision 2026-12-06, see the package comment).
	if pai := get("P-Asserted-Identity"); len(pai) > 0 {
		set("P-Asserted-Identity", pai)
	}
	// f) — location by value: Geolocation, Geolocation-Routing and "body"
	// all present, and policy allows it.
	geo, routing, body := get("Geolocation"), get("Geolocation-Routing"), get("body")
	if !e.cfg().LRF.ByValue || len(geo) == 0 || len(routing) == 0 || len(body) == 0 {
		return
	}
	set("Geolocation", geo)
	set("Geolocation-Routing", routing)
	// §5.12.2 item 6 b) iv — the LRF gives the Content-Type of the new body.
	if ct := get("Content-Type"); len(ct) > 0 {
		m.Set("Content-Type", ct[0])
	}
	m.Body = []byte(body[0])
}
