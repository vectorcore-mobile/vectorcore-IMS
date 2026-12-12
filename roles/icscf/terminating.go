package icscf

import (
	"vectorcore-ims/internal/cx"
	"vectorcore-ims/internal/proxy"
	"vectorcore-ims/internal/sip"
)

// terminating is TS 24.229 §5.3.2.1 for an initial request to a user: the HSS
// says which S-CSCF serves the user (user location query), and the request goes
// there with that S-CSCF as its topmost Route.
//
// OPEN: TS 24.229 §5.3.2.1 step 3 — PSI subdomains routed straight to an AS are
// not configured yet; every request is looked up in the HSS.
// OPEN: TS 24.229 §5.3.2.1 step 1a — pres: and im: URIs are not translated; the
// proxy refuses their schemes (416).
func (i *ICSCF) terminating(req *proxy.Request) proxy.Decision {
	i.Terminating.Add(1)
	m := req.Msg
	u, err := sip.ParseURI(m.RequestURI)
	if err != nil {
		return proxy.Decision{Reject: 400, Why: "bad Request-URI"}
	}
	if tel, ok := telFromSIP(u); ok {
		u = tel // step 1b
		m.RequestURI = tel.String()
	}
	query := u
	if isGRUU(u) {
		// Step 1c — the public identity is taken from the GRUU and the
		// Request-URI is left as it is. RFC 5627 §3.1.1 — a public GRUU is the
		// AOR with a "gr" parameter, so without it the AOR remains.
		// OPEN: RFC 5627 §3.1.2 — a temporary GRUU does not show the AOR; how
		// does the I-CSCF find the public identity for it? Its user part is
		// queried as it is, which the HSS will not know.
		query.Params = append(sip.Params(nil), u.Params...)
		query.Params.Del("gr")
	}
	public := canonical(query)
	if public == "" {
		return proxy.Decision{Reject: 404, Why: "Request-URI has no public identity form"}
	}
	a, err := i.hss.LocationInfo(public, false, nil)
	if err != nil {
		// OPEN: TS 24.229 §5.3.2.2 covers a negative answer (404) but not a
		// query that gets no answer. RFC 3261 §21.5.1 500 for now.
		// ref: Kamailio 6.1.1 lab icscf config answers 500 "Server error on LIR" (informational)
		return proxy.Decision{Reject: 500, Why: "HSS did not answer the LIR"}
	}
	if !a.Result.Success() {
		if a.Result == (cx.Result{Code: cx.UserUnknown, Experimental: true}) && u.Scheme == "tel" && i.cfg().Transit != "" {
			return i.transit(m, public)
		}
		code, why := lirRefusal(a.Result)
		return proxy.Decision{Reject: code, Why: why + ": " + a.Result.String()}
	}

	// TS 24.229 §5.3.2.1 step 2 — keep the icid-value, or add one (TS 32.260).
	if !hasICID(m.Get("P-Charging-Vector")) {
		m.Set("P-Charging-Vector", "icid-value="+newICID())
	}
	// TS 24.229 §5.3.2.1 step 3A — the Wildcarded-Identity goes into
	// P-Profile-Key only if we support that extension (RFC 5002); we do not.

	var targets []string
	reselect := false
	if a.ServerName != "" {
		// The assigned S-CSCF, or the AS hosting a PSI (TS 29.228 §6.1.4.1 step 2).
		if v, err := sip.ParseURI(a.ServerName); err != nil || !v.IsSIP() {
			// OPEN: TS 24.229 §5.3.2.1 — a Server-Name that is not a SIP URI is
			// not covered. RFC 3261 §21.5.1 500 for now.
			return proxy.Decision{Reject: 500, Why: "HSS sent a Server-Name that is not a SIP URI"}
		}
		targets = []string{a.ServerName}
		// OPEN: TS 24.229 §5.3.2.2 first case — when the assigned S-CSCF does
		// not answer and we support S-CSCF restoration, a LIR with
		// REGISTRATION_AND_CAPABILITIES gives the capabilities to pick another
		// one. Not done yet.
	} else {
		targets = i.choose(a.Capabilities)
		if len(targets) == 0 {
			i.noSCSCF(public, a.Capabilities)
			// OPEN: TS 24.229 §5.3.2 gives no answer for "no S-CSCF has the
			// mandatory capabilities" on a terminating request (600 is for
			// REGISTER, §5.3.1.3). RFC 3261 §21.5.1 500 for now.
			return proxy.Decision{Reject: 500, Why: "no S-CSCF has the required capabilities"}
		}
		// TS 24.229 §5.3.2.2 second case — a selected S-CSCF that does not
		// answer is replaced by another one with the capabilities.
		reselect = true
	}
	if !reselect {
		targets = targets[:1]
	}
	var hops []proxy.Hop
	for n, t := range targets {
		su, err := sip.ParseURI(t)
		if err != nil || !su.IsSIP() {
			i.log.Warn("S-CSCF name is not a SIP URI", "name", t)
			continue
		}
		addrs := i.resolve(su)
		if len(addrs) == 0 {
			continue
		}
		// TS 24.229 §5.3.2.1 — the S-CSCF's URI becomes the topmost Route. It
		// gets "lr": every IM CN subsystem entity is a loose router (TS 24.229
		// §4.3; RFC 3261 §19.1.1). Without it the S-CSCF would be taken for a
		// strict router (RFC 3261 §16.6 item 6).
		// ref: Kamailio 6.1.1 ims_icscf/scscf_list.c adds no "lr" but sets the
		// destination itself (informational; docs/kamailio-differences.md)
		h := i.hop(addrs[0], []string{"<" + withFlag(su, "lr").String() + ">"})
		if n > 0 {
			// §5.3.2.2 — "scscf-reselection" in the Request-URI of the request
			// to a newly selected S-CSCF.
			if u.IsSIP() {
				h.RequestURI = withFlag(u, "scscf-reselection").String()
			}
			// OPEN: TS 24.229 §5.3.2.2 — "scscf-reselection" is a SIP URI
			// parameter; where does it go when the Request-URI is a tel URI?
			// Left out.
		}
		hops = append(hops, h)
	}
	i.log.Info("terminating", "method", m.Method, "public", public, "result", a.Result.String(), "scscf", targets)
	if len(hops) == 0 {
		// No destination is handled as a transport error: RFC 3261 §16.9 counts
		// it as 503, which §16.7 item 6 turns into 500.
		return proxy.Decision{Reject: 500, Why: "S-CSCF not found"}
	}
	return proxy.Decision{Hops: hops}
}

// lirRefusal maps an LIA that is not a success to the answer.
//
// TS 24.229 §5.3.2.1 — the user does not exist: "may be a 404"; the user is
// not registered and has no services for that: "may be a 480".
// TS 24.229 §5.3.2.2 — any other negative answer: 404.
//
// A tel URI of an unknown user goes to the transit route instead, when one is
// configured (transit).
func lirRefusal(r cx.Result) (int, string) {
	switch {
	case r == cx.Result{Code: cx.UserUnknown, Experimental: true}:
		return 404, "user unknown"
	case r == cx.Result{Code: cx.IdentityNotRegistered, Experimental: true}:
		return 480, "user not registered"
	case !r.Experimental && (r.Code == 0 || r.Code/1000 == 3 || r.Code/1000 == 4):
		// OPEN: TS 24.229 §5.3.2.2 — protocol and transient errors (RFC 6733
		// §7.1.3, §7.1.4) are not a "negative response" about the user; the
		// same 500 as no answer for now.
		return 500, "HSS could not answer the LIR"
	}
	return 404, "HSS refused the LIR"
}

// transit is TS 24.229 §5.3.2.1 for a tel URI the HSS does not know, with
// request routeing attempted: option 1), "forward the request to the transit
// functionality for subsequent routeing" (Settings.Transit, normally the
// BGCF). The Request-URI stays the tel URI (step 1b already made it one).
//
// Option 2) (our own ENUM lookup, and number portability data) is not done:
// the operator's policy chooses one of the two, and the BGCF has the routes.
// Overlap signalling (multiple INVITEs) is not supported.
func (i *ICSCF) transit(m *sip.Message, public string) proxy.Decision {
	tu, _ := sip.ParseURI(i.cfg().Transit) // checked in Validate
	addrs := i.resolve(tu)
	i.log.Info("terminating", "method", m.Method, "public", public, "result", "user unknown", "transit", i.cfg().Transit)
	if len(addrs) == 0 {
		// As for an S-CSCF that cannot be found: RFC 3261 §16.9 and §16.7
		// item 6.
		return proxy.Decision{Reject: 500, Why: "transit route not found"}
	}
	// Every IM CN subsystem entity is a loose router (TS 24.229 §4.3).
	route := []string{"<" + withFlag(tu, "lr").String() + ">"}
	var hops []proxy.Hop
	for _, a := range addrs {
		// RFC 3263 §4.3 — the next address when one fails.
		hops = append(hops, i.hop(a, route))
	}
	return proxy.Decision{Hops: hops}
}
