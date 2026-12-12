package scscf

import (
	"net/netip"
	"strconv"
	"strings"
	"time"

	"vectorcore-ims/internal/cx"
	"vectorcore-ims/internal/proxy"
	"vectorcore-ims/internal/sip"
)

// P-CSCF restoration by the terminating S-CSCF: TS 23.380 §5.4 (HSS based)
// and §5.5 (PCRF based); TS 24.229 §5.4.3.3 steps 13E to 13G and the
// paragraphs after step 14. Operator decision 2026-12-04: our S-CSCF
// supports it. One method is chosen by restoration.method.
//
// Not yet:
//   - OPEN: TS 23.380 §5.4.2.1 NOTE 1, §5.5.2 NOTE 2 — the optional "P-CSCF
//     Restoration Ongoing Timer" is not run.
//   - OPEN: TS 23.380 §5.5.2 option b) (the INVITE kept until the UE has
//     registered again) is not built; option a) is.
//   - OPEN: the user becomes "Unregistered" (TS 23.380 §5.4.2.1 step 5,
//     §5.5.2 step 4a), but this S-CSCF keeps no state for unregistered users:
//     the registration is removed and later requests get 480, as for a user
//     with no contact. No reg event NOTIFY or third-party REGISTER is sent:
//     neither clause asks for one, and the P-CSCF is the one that failed.
//   - OPEN: sessions of the contacts removed are not released (TS 23.380
//     names no release; the P-CSCF that held them failed).
//   - OPEN: with several contacts behind different P-CSCFs, which one failed
//     is not known at the end of the sequential search; restoration then
//     does not start.

// Restoration methods (restoration.method).
const (
	RestoreNone = "none"
	RestoreHSS  = "hss"
	RestorePCRF = "pcrf"
)

// Restoration configures P-CSCF restoration.
type Restoration struct {
	Method string
	// Wait is the "configurable time" with no response from the P-CSCF
	// (TS 24.229 §5.4.3.3, after step 14, b); NOTE 24: less than timers B
	// and F). Method hss only.
	Wait time.Duration
	// Alternative is the URI of the alternative P-CSCF (TS 24.229 §5.4.3.3
	// step 13G; NOTE 22: "implementation dependent"). Method pcrf only.
	Alternative string
}

// pcscfKey names the P-CSCF of a binding: the first Path entry's host and
// port, lower case (TS 24.229 §5.4.3.3 13E: "identified by the bottommost
// Route header field").
func pcscfKey(path []string) string {
	if len(path) == 0 {
		return ""
	}
	n, err := sip.ParseNameAddr(path[0])
	if err != nil {
		return ""
	}
	u, err := sip.ParseURI(n.URI)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Host) + ":" + strconv.Itoa(u.Port)
}

// pcscfDown records a P-CSCF as not reachable (method hss) or in a
// non-working state (method pcrf), with the addresses that failed.
func (s *SCSCF) pcscfDown(key string, hops []proxy.Hop) {
	if key == "" {
		return
	}
	var addrs []netip.Addr
	for _, h := range hops {
		addrs = append(addrs, h.Dest.Addr.Addr())
	}
	s.downMu.Lock()
	if _, was := s.down[key]; !was {
		s.log.Warn("P-CSCF considered not reachable", "pcscf", key)
	}
	s.down[key] = addrs
	s.downMu.Unlock()
}

// isDown reports a P-CSCF recorded by pcscfDown.
func (s *SCSCF) isDown(key string) bool {
	s.downMu.Lock()
	defer s.downMu.Unlock()
	_, ok := s.down[key]
	return ok
}

// heardFrom: TS 24.229 §5.4.1.2 (10576, 10578) and §5.4.3.3 (11928, 11930);
// TS 23.380 §5.4.2.2.1 — a request (REGISTER included) from a P-CSCF makes
// it reachable again.
func (s *SCSCF) heardFrom(a netip.Addr) {
	s.downMu.Lock()
	defer s.downMu.Unlock()
	for k, addrs := range s.down {
		for _, x := range addrs {
			if x == a {
				delete(s.down, k)
				s.log.Info("P-CSCF reachable again", "pcscf", k)
				break
			}
		}
	}
}

// validIMSI: TS 23.003 §2.2 — digits only, at most 15 (MCC, MNC, MSIN).
func validIMSI(v string) bool {
	return len(v) >= 6 && len(v) <= 15 && strings.Trim(v, "0123456789") == ""
}

// restoreFailed reports the outcome after the last hop that makes the
// S-CSCF start HSS-based restoration (TS 24.229 §5.4.3.3, after step 14):
// a) 404; b) no response; c) 408 or 504 with "Restoration-Info: noresponse"
// from a UE that did not register as an ICS server. down tells whether the
// P-CSCF is then "not reachable" (b, c).
func restoreFailed(last *sip.Message, ics bool) (start, down bool) {
	switch {
	case last == nil:
		return true, true
	case last.StatusCode == 404:
		return true, false
	case (last.StatusCode == 408 || last.StatusCode == 504) && !ics &&
		strings.EqualFold(strings.TrimSpace(last.Get("Restoration-Info")), "noresponse"):
		return true, true
	}
	return false, false
}

// restore unregisters the served identity's bindings behind the failed
// P-CSCF and tells the HSS: TS 23.380 §5.4.2.1 step 4 (SAR UNREGISTERED_USER
// with the P-CSCF Restoration Indication; the HSS starts the restoration) or
// §5.5.2 step 4a (TS 29.229 §6.3.15 TIMEOUT_DEREGISTRATION_STORE_SERVER_NAME:
// "identified a P-CSCF failure ... started the PCRF-based P-CSCF Restoration
// procedure"; the alternative P-CSCF starts it towards the PCRF).
//
// TS 23.380 §5.4.2.1 step 4 — a public identity registered with more than
// one private identity: "a deregistration request ... for the corresponding
// Public User Identity and Private User Identity pair", SAR
// ADMINISTRATIVE_DEREGISTRATION with the indication (TS 29.228 §6.1.2.1 names
// both types for it); with one, UNREGISTERED_USER.
func (s *SCSCF) restore(private, public, key string) {
	shared := len(s.privatesOf(canonical(public))) > 1
	sub := s.subscriber(private)
	defer s.release(sub)
	n := 0
	for _, reg := range sub.regs {
		if !reg.holds([]string{public}) {
			continue
		}
		var gone []*binding
		for _, b := range reg.bindings {
			if pcscfKey(b.path) == key {
				gone = append(gone, b)
			}
		}
		for _, b := range gone {
			reg.remove(b)
		}
		n += len(gone)
		if len(gone) == 0 || len(reg.bindings) > 0 {
			continue
		}
		delete(sub.regs, reg.public)
		q := cx.AssignRequest{Public: []string{reg.public}, Private: sub.private, ServerName: s.cfg().Name, HaveData: true, HSS: sub.hss}
		switch {
		case s.cfg().Restoration.Method == RestoreHSS && shared:
			q.Type, q.Restoration = cx.AdministrativeDereg, true
		case s.cfg().Restoration.Method == RestoreHSS:
			q.Type, q.Restoration = cx.UnregisteredUser, true
		default:
			q.Type = cx.TimeoutDeregistrationStore
		}
		a, err := s.hss.ServerAssignment(q)
		switch {
		case err != nil:
			s.log.Warn("restoration SAR not answered", "public", reg.public, "error", err)
		case a.Result.Experimental && a.Result.Code == cx.ServingNodeFeatureUnsupported:
			// TS 29.228 §6.1.2.1 — no serving node of the user supports it.
			s.log.Warn("restoration not possible: no serving node supports it", "public", reg.public)
		case !a.Result.Success():
			s.log.Warn("restoration SAR refused", "public", reg.public, "result", a.Result.String())
		}
	}
	if n == 0 {
		return
	}
	s.Counters.Restorations.Add(1)
	s.log.Info("P-CSCF restoration started", "method", s.cfg().Restoration.Method, "public", public, "pcscf", key, "contacts", n)
	s.reindex(sub)
	s.publish(sub) // the others sharing the identity stop seeing them; no NOTIFY (above)
}

// restorable is a contact a request to the served user went to, with what
// restoration needs: its user and IMSI, and its wave (routing.go, toContacts).
type restorable struct {
	contact, private, imsi string
	wave                   int
}

// restoreAll starts the restoration of each user with a contact behind the
// P-CSCF key, once each.
func restoreAll(s *SCSCF, contacts []restorable, public, key string) {
	done := map[string]bool{}
	for _, c := range contacts {
		if !done[c.private] {
			done[c.private] = true
			go s.restore(c.private, public, key)
		}
	}
}

// restoration is the Decision.Recover of a request to the served user's
// contacts, all behind the P-CSCF key (TS 24.229 §5.4.3.3, after step 14).
func (s *SCSCF) restoration(m *sip.Message, ch *chain, public, key string, ics, haveIMSI bool, hops []proxy.Hop,
	contacts []restorable, rr string, track func(*sip.Message, bool)) func(*sip.Message, bool) (*sip.Message, proxy.Decision, bool) {
	orig := m.Clone() // before the proxy readies it
	viaAlt := false
	var rec func(*sip.Message, bool) (*sip.Message, proxy.Decision, bool)
	rec = func(last *sip.Message, _ bool) (*sip.Message, proxy.Decision, bool) {
		if s.cfg().Restoration.Method == RestoreHSS {
			start, down := restoreFailed(last, ics)
			if !start {
				return nil, proxy.Decision{}, false
			}
			if down {
				s.pcscfDown(key, hops) // "if b) or c) above applied"
			}
			restoreAll(s, contacts, public, key)
			return nil, proxy.Decision{Reject: 480, Why: "P-CSCF failed; restoration started"}, true
		}
		switch {
		case last != nil && last.StatusCode == 404:
			// TS 24.229 §5.4.3.3 — a 404: the P-CSCF is in a non-working state;
			// TS 23.380 §5.5.2 steps 4a, 4b — option a), an error response.
			// OPEN: the clause names no code; 480 as for the HSS method.
			if !viaAlt {
				s.pcscfDown(key, hops)
			}
			restoreAll(s, contacts, public, key)
			return nil, proxy.Decision{Reject: 480, Why: "P-CSCF lost the registration; restoration started"}, true
		case last == nil && !viaAlt && haveIMSI:
			// NOTE 23 — "implementation dependent" how the S-CSCF finds a P-CSCF
			// in a non-working state: no response is taken as one. Step 13G —
			// the request goes to the alternative P-CSCF, which starts the
			// restoration towards the PCRF (TS 23.380 §5.5.2 steps 2a, 3, 5).
			s.pcscfDown(key, hops)
			// The contacts are forked to as before (routing.go, toContacts).
			var alt []proxy.Target
			for _, c := range contacts {
				if h := s.contactHops(c.contact, []string{"<" + s.cfg().Restoration.Alternative + ">"}); len(h) > 0 {
					for i := range h {
						if c.imsi != "" {
							h[i].Edit = restorationInfo(c.imsi)
						}
					}
					alt = append(alt, proxy.Target{Hops: h, Wave: c.wave})
				}
			}
			if len(alt) == 0 {
				return nil, proxy.Decision{}, false
			}
			viaAlt = true
			return orig.Clone(), proxy.Decision{Targets: alt, RecordRoute: rr, Recover: rec, OnResponse: track}, true
		}
		return nil, proxy.Decision{}, false
	}
	return rec
}
