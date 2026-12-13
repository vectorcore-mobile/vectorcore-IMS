package icscf

import (
	"slices"
	"strings"

	"vectorcore-ims/internal/cx"
	"vectorcore-ims/internal/proxy"
	"vectorcore-ims/internal/sip"
)

// reselectRegister is the Decision.Recover of a REGISTER sent to the S-CSCF
// the HSS has assigned (TS 24.229 §5.3.1.3, second bullet of the "then"
// list). When that S-CSCF does not answer, or answers 3xx or 480, a UAR with
// REGISTRATION_AND_CAPABILITIES (TS 29.228 table 6.1.1.1) gives the
// capabilities, and the REGISTER goes to a newly selected S-CSCF that is not
// the assigned one. Whether reselection is allowed at all (mayReselect) was
// decided before. orig is the REGISTER as Route left it.
func (i *ICSCF) reselectRegister(orig *sip.Message, q cx.UserAuthorization, assigned string) func(*sip.Message, bool) (*sip.Message, proxy.Decision, bool) {
	return func(last *sip.Message, _ bool) (*sip.Message, proxy.Decision, bool) {
		if last != nil && last.StatusCode/100 != 3 && last.StatusCode != 480 {
			return nil, proxy.Decision{}, false
		}
		q.Type = cx.RegistrationAndCapabilities
		a, err := i.hss.UserAuthorization(q)
		if err != nil {
			// §5.3.1.3 — the query "cannot be completed": 480.
			return nil, proxy.Decision{Reject: 480, Why: "HSS did not answer the UAR for capabilities"}, true
		}
		if !a.Result.Success() {
			return nil, proxy.Decision{Reject: uarRefusal(a.Result), Why: "HSS refused the UAR for capabilities: " + a.Result.String()}, true
		}
		if a.ServerName != "" {
			// TS 29.228 §6.1.1.1 step 5 — an HSS without IMS restoration
			// gives the assigned S-CSCF again: nothing to select from, so the
			// failure is passed on.
			i.log.Warn("S-CSCF failed; HSS gave no capabilities to reselect", "public", q.Public, "scscf", assigned)
			return nil, proxy.Decision{}, false
		}
		all := i.choose(a.Capabilities)
		if len(all) == 0 {
			// §5.3.1.3 — no S-CSCF has the mandatory capabilities: 600.
			i.noSCSCF(q.Public, a.Capabilities)
			return nil, proxy.Decision{Reject: 600, Why: "no S-CSCF has the required capabilities"}, true
		}
		targets := without(all, assigned)
		if len(targets) == 0 {
			// OPEN: TS 24.229 §5.3.1.3 — only the failed S-CSCF has the
			// capabilities. Is that "cannot select a S-CSCF which fulfils the
			// mandatory capabilities" (600)? The failure is passed on for now.
			i.log.Warn("S-CSCF failed; no other S-CSCF has the capabilities", "public", q.Public, "scscf", assigned)
			return nil, proxy.Decision{}, false
		}
		hops := i.registerHops(targets, 0)
		if len(hops) == 0 {
			return nil, proxy.Decision{}, false
		}
		i.Reselections.Add(1)
		i.log.Info("REGISTER: S-CSCF reselected", "public", q.Public, "failed", assigned, "scscf", targets)
		return orig.Clone(), registerDecision(hops), true
	}
}

// reselectTerminating is the Decision.Recover of a request sent to the
// S-CSCF the HSS has assigned (TS 24.229 §5.3.2.2, first case; TS 23.380
// §4.3.3). When that S-CSCF does not answer, a LIR with
// REGISTRATION_AND_CAPABILITIES (TS 29.228 table 6.1.4.1) gives the
// capabilities, and the request goes to a newly selected S-CSCF that is not
// the assigned one. A response, provisional ones included, means the S-CSCF
// answered: no reselection. orig is the request as Route left it; u is its
// Request-URI.
//
// OPEN: TS 24.229 §5.3.2.2 — "Re-selection shall be performed until SIP
// transaction timer expires". Each newly selected S-CSCF is tried once, in
// turn, with its own transaction timers; is one overall timer meant?
func (i *ICSCF) reselectTerminating(orig *sip.Message, u sip.URI, public, assigned string) func(*sip.Message, bool) (*sip.Message, proxy.Decision, bool) {
	return func(last *sip.Message, heard bool) (*sip.Message, proxy.Decision, bool) {
		if last != nil || heard {
			return nil, proxy.Decision{}, false
		}
		typ := cx.RegistrationAndCapabilities
		a, err := i.hss.LocationInfo(public, false, &typ)
		switch {
		case err != nil:
			i.log.Warn("S-CSCF did not answer; HSS did not answer the LIR for capabilities", "public", public, "scscf", assigned)
			return nil, proxy.Decision{}, false
		case !a.Result.Success() || a.ServerName != "":
			// TS 29.228 §6.1.4.1 — an HSS without IMS restoration gives the
			// assigned S-CSCF again; the AS of a PSI gets 5012.
			i.log.Warn("S-CSCF did not answer; HSS gave no capabilities to reselect", "public", public, "scscf", assigned, "result", a.Result.String())
			return nil, proxy.Decision{}, false
		}
		all := i.choose(a.Capabilities)
		if len(all) == 0 {
			i.noSCSCF(public, a.Capabilities)
		}
		targets := without(all, assigned)
		hops := i.terminatingHops(u, targets, 0)
		if len(hops) == 0 {
			i.log.Warn("S-CSCF did not answer; no other S-CSCF to reselect", "public", public, "scscf", assigned)
			return nil, proxy.Decision{}, false
		}
		i.Reselections.Add(1)
		i.log.Info("terminating: S-CSCF reselected", "method", orig.Method, "public", public, "failed", assigned, "scscf", targets)
		return orig.Clone(), proxy.Decision{Hops: hops}, true
	}
}

// without is list less the S-CSCF failed. RFC 3261 §19.1.4 — URIs are
// compared as SIP URIs: the host case-insensitively; an absent port does not
// match an explicit one.
func without(list []string, failed string) []string {
	f, err := sip.ParseURI(failed)
	return slices.DeleteFunc(slices.Clone(list), func(s string) bool {
		u, err2 := sip.ParseURI(s)
		if err != nil || err2 != nil {
			return s == failed
		}
		return u.Scheme == f.Scheme && u.User == f.User && strings.EqualFold(u.Host, f.Host) && u.Port == f.Port
	})
}
