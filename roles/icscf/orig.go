package icscf

import (
	"strings"

	"vectorcore-ims/internal/proxy"
	"vectorcore-ims/internal/sip"
)

// originating is TS 24.229 §5.3.2.1A: an initial request whose topmost Route
// (ours) has "orig", normally from an AS acting for a user (TS 23.228
// §5.6.5). The HSS is asked for the calling user's S-CSCF (user location query
// with Originating-Request, TS 29.228 table 6.1.4.1), and the request goes
// there with "orig" on its Route entry, so the S-CSCF runs the originating
// procedures. The caller has checked the trust domain (403 otherwise).
//
// Not done: Resource-Priority treatment, RFC 4028 session refresh ("may"),
// "fe-addr" (local policy), P-User-Database ("optionally") and P-Profile-Key
// (we do not support RFC 5002), as in terminating.
func (i *ICSCF) originating(req *proxy.Request) proxy.Decision {
	i.Originating.Add(1)
	m := req.Msg
	// §5.3.2.1A — P-Profile-Key is discarded in requests and responses.
	m.Del("P-Profile-Key")
	u, ok := servedUser(m)
	if !ok {
		// OPEN: TS 24.229 §5.3.2.1A names no answer for a request with neither
		// P-Served-User nor P-Asserted-Identity. 403 for now: there is no user
		// to act for.
		return proxy.Decision{Reject: 403, Why: "orig request without P-Served-User or P-Asserted-Identity"}
	}
	public := canonical(u)
	if public == "" {
		return proxy.Decision{Reject: 404, Why: "served user has no public identity form"}
	}
	a, err := i.hss.LocationInfo(public, true, nil)
	if err != nil {
		// As in terminating (OPEN there): 500.
		return proxy.Decision{Reject: 500, Why: "HSS did not answer the LIR"}
	}
	if !a.Result.Success() {
		// §5.3.2.1A — "an appropriate unsuccessful SIP response ... may be a
		// 404 (Not found) response or 604 (Does not exist anywhere)": 404
		// when the user is unknown, as for terminating requests.
		code, why := lirRefusal(a.Result)
		return proxy.Decision{Reject: code, Why: why + ": " + a.Result.String()}
	}

	// Step 2 — keep the icid-value, or add one (TS 32.260); stored for the
	// responses.
	pcv := m.Get("P-Charging-Vector")
	if !hasICID(pcv) {
		pcv = "icid-value=" + newICID()
		if v := m.Get("P-Charging-Vector"); v != "" {
			pcv += ";" + v
		}
		m.Set("P-Charging-Vector", pcv)
	}
	icid := pcvParam(pcv, "icid-value")
	origIOI := pcvParam(pcv, "orig-ioi")

	var targets []string
	asPSI := false
	switch {
	case a.ServerName != "":
		if v, err := sip.ParseURI(a.ServerName); err != nil || !v.IsSIP() {
			return proxy.Decision{Reject: 500, Why: "HSS sent a Server-Name that is not a SIP URI"}
		}
		targets = []string{a.ServerName}
		// TS 29.229 §6.3.59 — LIA-Flags says the name is the AS hosting a
		// PSI. OPEN: an HSS that does not set LIA-Flags gives no way to tell an
		// AS from an S-CSCF; such a name gets "orig" as an S-CSCF.
		asPSI = a.PSIDirect
	default:
		targets = i.choose(a.Capabilities)
		if len(targets) == 0 {
			i.noSCSCF(public, a.Capabilities)
			// As for terminating requests (OPEN there): 500.
			return proxy.Decision{Reject: 500, Why: "no S-CSCF has the required capabilities"}
		}
	}
	// OPEN: TS 24.229 §5.3.2.2 — reselection with "scscf-reselection" in the
	// Request-URI is written for the terminating procedure; on an originating
	// request the Request-URI is the called party. Each capable S-CSCF is
	// tried in turn, without the parameter; no restoration LIR.
	rest, _ := m.List("Route")
	var hops []proxy.Hop
	for _, t := range targets {
		su, _ := sip.ParseURI(t)
		addrs := i.resolve(su)
		if len(addrs) == 0 {
			continue
		}
		// Step 1 — the S-CSCF (or the AS hosting a PSI) as the topmost Route,
		// with "orig" on the S-CSCF's URI only. Step 5 — forwarded on it. "lr"
		// as in terminating (TS 24.229 §4.3).
		top := withFlag(su, "lr")
		if !asPSI {
			top = withFlag(top, "orig")
		}
		hops = append(hops, i.hop(addrs[0], append([]string{"<" + top.String() + ">"}, rest...)))
	}
	i.log.Info("originating", "method", m.Method, "served", public, "result", a.Result.String(), "next", targets, "psi_as", asPSI)
	if len(hops) == 0 {
		// RFC 3261 §16.9 and §16.7 item 6, as in terminating.
		return proxy.Decision{Reject: 500, Why: "S-CSCF not found"}
	}
	ioi := i.cfg().IOI
	return proxy.Decision{
		Hops: hops,
		OnResponse: func(r *sip.Message, _ bool) {
			r.Del("P-Profile-Key")
			// §5.3.2.1A — a response to the AS: P-Charging-Function-Addresses
			// stays (the AS is inside our network); a P-Charging-Vector with
			// the type 3 "orig-ioi" received in the request, if any, and our
			// type 3 "term-ioi". icid-value is mandatory in it (RFC 7315
			// §5.6): the one stored from the request.
			if ioi == "" {
				return
			}
			v := "icid-value=" + icid
			if isType3(origIOI) {
				v += ";orig-ioi=" + origIOI
			}
			r.Set("P-Charging-Vector", v+";term-ioi="+ioiType3(ioi))
		},
	}
}

// servedUser is the user an orig request acts for (TS 24.229 §5.3.2.1A):
// P-Served-User (RFC 5502) if present, else P-Asserted-Identity.
//
// OPEN: §5.3.2.1A — with two P-Asserted-Identity values (a SIP and a tel URI
// of the same user, RFC 3325 §9.1) the first is used.
func servedUser(m *sip.Message) (sip.URI, bool) {
	for _, h := range []string{"P-Served-User", "P-Asserted-Identity"} {
		list, _ := m.List(h)
		if len(list) == 0 {
			continue
		}
		n, err := sip.ParseNameAddr(list[0])
		if err != nil {
			return sip.URI{}, false
		}
		u, err := sip.ParseURI(n.URI)
		return u, err == nil
	}
	return sip.URI{}, false
}

// pcvParam returns a parameter of a P-Charging-Vector value, or "".
func pcvParam(v, name string) string {
	for _, p := range strings.Split(v, ";") {
		k, val, _ := strings.Cut(strings.TrimSpace(p), "=")
		if strings.EqualFold(strings.TrimSpace(k), name) {
			return strings.TrimSpace(val)
		}
	}
	return ""
}

// isType3 reports a type 3 IOI value (TS 24.229 §7.2A.5.2.1): quoted, with
// the "Type 3" prefix.
func isType3(v string) bool {
	return strings.HasPrefix(v, `"Type 3`) && strings.HasSuffix(v, `"`) && len(v) > len(`"Type 3"`)
}
