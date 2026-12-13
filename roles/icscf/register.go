package icscf

import (
	"strings"

	"vectorcore-ims/internal/cx"
	"vectorcore-ims/internal/proxy"
	"vectorcore-ims/internal/sip"
)

// register is TS 24.229 §5.3.1: the I-CSCF asks the HSS which S-CSCF serves the
// user and forwards the REGISTER there, statefully (§5.3.1.1).
func (i *ICSCF) register(req *proxy.Request, trusted bool) proxy.Decision {
	i.Registrations.Add(1)
	m := req.Msg
	// TS 24.229 §5.3.1.2 — only from inside the trust domain (TS 33.210).
	if !trusted {
		return proxy.Decision{Reject: 403, Why: "REGISTER from an untrusted source"}
	}
	to, err := sip.ParseNameAddr(m.Get("To"))
	if err != nil {
		return proxy.Decision{Reject: 400, Why: "bad To"}
	}
	tu, err := sip.ParseURI(to.URI)
	public := canonical(tu)
	if err != nil || public == "" {
		return proxy.Decision{Reject: 400, Why: "To is not a public user identity"}
	}
	// TS 24.229 §5.3.1.2 — the private identity is the Authorization username,
	// or else derived from To.
	private := sip.DigestGet(m.Get("Authorization"), "username")
	if private == "" {
		private = privateFromTo(m.Get("To"))
	}
	visited := visitedNetwork(m)
	if visited == "" {
		// OPEN: TS 29.228 table 6.1.1.1 makes Visited-Network-Identifier
		// mandatory, and the P-CSCF adds P-Visited-Network-ID (TS 24.229
		// §5.2.2.1), but no clause says how the I-CSCF answers a REGISTER
		// without it. 400 for now.
		// ref: Kamailio 6.1.1 ims_icscf/registration.c answers 400 (informational)
		return proxy.Decision{Reject: 400, Why: "no P-Visited-Network-ID"}
	}
	typ := cx.Registration
	if deRegistration(m) {
		typ = cx.DeRegistration // TS 29.229 §6.3.24
	}
	// OPEN: TS 29.228 table 6.1.1.1 — UAR-Flags marks an IMS emergency
	// registration, but no I-CSCF clause of TS 24.229 says how the I-CSCF
	// recognises one (the "sos" Contact parameter of TS 24.229 §7.2A.13?). Never set.
	a, err := i.hss.UserAuthorization(cx.UserAuthorization{Public: public, Private: private, Visited: visited, Type: typ})
	if err != nil {
		// TS 24.229 §5.3.1.3 — the query "cannot be completed, e.g. due to
		// time-out": 480.
		return proxy.Decision{Reject: 480, Why: "HSS did not answer the UAR"}
	}
	if !a.Result.Success() {
		code := uarRefusal(a.Result)
		return proxy.Decision{Reject: code, Why: "HSS refused the UAR: " + a.Result.String()}
	}

	q := cx.UserAuthorization{Public: public, Private: private, Visited: visited, Type: typ}
	var targets []string
	reselect := i.mayReselect(m)
	assigned := a.ServerName != ""
	if assigned {
		// TS 24.229 §5.3.1.2 — "a valid SIP URI" from the HSS; one that is not
		// is "incorrect information from the HSS" (§5.3.1.3): 480.
		if u, err := sip.ParseURI(a.ServerName); err != nil || !u.IsSIP() {
			return proxy.Decision{Reject: 480, Why: "HSS sent a Server-Name that is not a SIP URI"}
		}
		targets = []string{a.ServerName}
	} else {
		targets = i.choose(a.Capabilities)
		if len(targets) == 0 {
			// TS 24.229 §5.3.1.3 — no S-CSCF has the mandatory capabilities: 600.
			i.noSCSCF(public, a.Capabilities)
			return proxy.Decision{Reject: 600, Why: "no S-CSCF has the required capabilities"}
		}
		if !reselect {
			targets = targets[:1]
		}
	}
	hops := i.registerHops(targets, 1)
	i.log.Info("REGISTER", "public", public, "type", typ, "result", a.Result.String(), "scscf", targets)
	if len(hops) == 0 {
		// The selected S-CSCF cannot be reached: as if it did not answer.
		return proxy.Decision{Reject: 504, Why: "S-CSCF not found"}
	}
	d := registerDecision(hops)
	if assigned && reselect {
		// §5.3.1.3 second bullet — the assigned S-CSCF failed: ask the HSS
		// for capabilities and select another one.
		d.Recover = i.reselectRegister(m.Clone(), q, a.ServerName)
	}
	return d
}

// registerHops makes a hop for each S-CSCF; from index fresh on they are newly
// selected ones.
func (i *ICSCF) registerHops(targets []string, fresh int) []proxy.Hop {
	var hops []proxy.Hop
	for n, t := range targets {
		u, err := sip.ParseURI(t)
		if err != nil || !u.IsSIP() {
			i.log.Warn("S-CSCF name is not a SIP URI", "name", t)
			continue
		}
		// TS 24.229 §5.3.1.2 — the Request-URI becomes the S-CSCF's URI.
		// §5.3.1.3 — a newly selected S-CSCF gets "scscf-reselection" in it.
		ruri := u
		if n >= fresh {
			ruri = withFlag(u, "scscf-reselection")
		}
		// One address per S-CSCF: a later hop is a different S-CSCF, as
		// §5.3.1.3 requires ("shall not be one of any S-CSCFs selected
		// previously").
		addrs := i.resolve(u)
		if len(addrs) == 0 {
			continue
		}
		h := i.hop(addrs[0], nil)
		h.RequestURI = ruri.String()
		// TS 24.229 §5.3.1.3 NOTE 2 — a local timer, shorter than timer F,
		// may decide that the S-CSCF did not answer.
		h.Timeout = i.cfg().RegisterTimeout
		hops = append(hops, h)
	}
	return hops
}

func registerDecision(hops []proxy.Hop) proxy.Decision {
	return proxy.Decision{
		Hops: hops,
		// TS 24.229 §5.3.1.3 — a 3xx or 480 from the S-CSCF, or no answer (also
		// by Hop.Timeout), means another S-CSCF; with none left and no answer, 504.
		TryNext:  func(code int) bool { return code/100 == 3 || code == 480 },
		NoAnswer: 504,
	}
}

// mayReselect is the condition list of TS 24.229 §5.3.1.3 under which another
// S-CSCF may be tried.
func (i *ICSCF) mayReselect(m *sip.Message) bool {
	auth := m.Get("Authorization")
	if auth == "" {
		return i.cfg().Restoration
	}
	switch ip := sip.DigestGet(auth, "integrity-protected"); {
	case ip == "", strings.EqualFold(ip, "no"):
		return true
	default:
		return i.cfg().Restoration
	}
}

// uarRefusal maps a UAA that is not a success to the answer to the UE.
//
// TS 24.229 §5.3.1.3 — "a negative response" from the HSS: 403; the query
// "cannot be completed, e.g. due to time-out or incorrect information": 480.
// Protocol errors and transient failures (RFC 6733 §7.1.3, §7.1.4) and an
// answer without a result mean the query was not completed.
//
// OPEN: TS 29.228 §6.1.1.1 — the HSS answers DIAMETER_UNABLE_TO_COMPLY (5012)
// when it "cannot fulfil the received request, e.g. due to database error". Is
// that a negative response (403) or a query that could not be completed (480)?
// Treated as negative for now, like every other permanent failure.
func uarRefusal(r cx.Result) int {
	if !r.Experimental && (r.Code == 0 || r.Code/1000 == 3 || r.Code/1000 == 4) {
		return 480
	}
	return 403
}
