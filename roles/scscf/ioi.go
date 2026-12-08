package scscf

import (
	"vectorcore-ims/internal/proxy"
	"vectorcore-ims/internal/sip"
)

// Inter operator identifiers (TS 24.229 §4.5.4): "orig-ioi" and "term-ioi"
// in P-Charging-Vector. Type 1 between the P-CSCF and us, type 2 between us
// and the other end's network, type 3 between us and an application server.
// The value is ims.ioi; with none, none is added.
//
// Not yet: received IOIs are not stored for charging records (we write none),
// and requests in a dialog keep the P-Charging-Vector they came with.

// Types of IOI.
const (
	ioiType1 = 1
	ioiType2 = 2
	ioiType3 = 3
)

// ioiValue writes an IOI of a type (TS 24.229 §7.2A.5.2.1): types 1 and 3 as a
// quoted string, the "Type 1" or "Type 3" prefix followed by the value; type 2
// as the value alone.
//
// OPEN: §7.2A.5.2.1 says the prefix (table 7.2A.5A, exactly "Type 1") is
// "followed by the IOI value" and shows no separator, so none is written. Not
// yet checked against another network's messages.
func ioiValue(t int, v string) string {
	switch t {
	case ioiType1:
		return `"Type 1` + v + `"`
	case ioiType3:
		return `"Type 3` + v + `"`
	}
	return v
}

// ioi is our IOI of a type, or "" when none is configured.
func (s *SCSCF) ioi(t int) string {
	v := s.cfg().IOI
	if v == "" {
		return ""
	}
	return ioiValue(t, v)
}

// setPCV sets a P-Charging-Vector, or removes it when nothing is left.
func setPCV(m *sip.Message, v string) {
	if v == "" {
		m.Del("P-Charging-Vector")
		return
	}
	m.Set("P-Charging-Vector", v)
}

// requestIOI puts our "orig-ioi" of a type in a request in place of any
// received IOIs, with no "term-ioi" (TS 24.229 §5.4.3.2 steps 5 d) and 7 b),
// §5.4.3.3 steps 4 d) and 7). A request without a P-Charging-Vector gets
// none: it would have no "icid-value" (RFC 7315 §5.6).
func (s *SCSCF) requestIOI(m *sip.Message, t int) {
	pcv := m.Get("P-Charging-Vector")
	if pcv == "" {
		return
	}
	v := withoutParams(pcv, "orig-ioi", "term-ioi", "transit-ioi")
	if ours := s.ioi(t); ours != "" && v != "" {
		v += ";orig-ioi=" + ours
	}
	setPCV(m, v)
}

// responseIOI changes the responses of one pass through us. orig is the
// "orig-ioi" of the request as it reached us on this pass, icid its
// "icid-value"; term is the type of our "term-ioi": 1 towards the P-CSCF, 2
// towards the network that sent a terminating request, 3 towards an AS.
//
// Originating (TS 24.229 §5.4.3.2, after step 16): for a response "containing a
// "term-ioi" header field parameter", the received IOIs are removed, the
// stored "orig-ioi" and our "term-ioi" are included.
// Terminating (§5.4.3.3): towards an AS the same with a type 3 "term-ioi";
// otherwise a type 2 "term-ioi" with the received "orig-ioi" (a) and 2) of the
// paragraphs on responses), for any response.
func (s *SCSCF) responseIOI(d proxy.Decision, originating bool, orig, icid string, term int) proxy.Decision {
	if d.Reject != 0 || s.cfg().IOI == "" {
		return d
	}
	then := d.OnResponse
	d.OnResponse = func(r *sip.Message, local bool) {
		if then != nil {
			then(r, local)
		}
		pcv := r.Get("P-Charging-Vector")
		switch {
		case originating && pcvParam(pcv, "term-ioi") == "":
			return
		case pcv == "" && icid == "":
			return // RFC 7315 §5.6: no icid-value to send
		case pcv == "":
			pcv = "icid-value=" + icid
		}
		v := withoutParams(pcv, "orig-ioi", "term-ioi", "transit-ioi")
		if v == "" {
			return
		}
		if orig != "" {
			v += ";orig-ioi=" + orig
		}
		r.Set("P-Charging-Vector", v+";term-ioi="+s.ioi(term))
	}
	if rec := d.Recover; rec != nil {
		// The decision a failed AS leads to replaces this one: its responses
		// go the same way.
		d.Recover = func(last *sip.Message, heard bool) (*sip.Message, proxy.Decision, bool) {
			m, nd, ok := rec(last, heard)
			if ok {
				nd = s.responseIOI(nd, originating, orig, icid, term)
			}
			return m, nd, ok
		}
	}
	return d
}
