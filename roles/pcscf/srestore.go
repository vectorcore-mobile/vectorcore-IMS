package pcscf

import (
	"html"
	"time"

	"vectorcore-ims/internal/proxy"
	"vectorcore-ims/internal/sip"
)

// SCSCFRestoration is the P-CSCF's part of S-CSCF restoration (TS 23.380
// §4.4.3, TS 24.229 §5.2.6.3.2A): a phone whose S-CSCF cannot be reached is
// told to register again, so that it gets a working one.
type SCSCFRestoration struct {
	Enabled bool
	// Wait is how long the S-CSCF may take to answer an initial INVITE at all,
	// 100 Trying included.
	Wait   time.Duration
	Reason string // the phone may show it to the user
}

// scscfSilent makes dec answer a request from a phone with the 504 of TS
// 24.229 §5.2.6.3.2A when "there is no response to the service request and its
// retransmissions", or no transport to the next hop. Emergency requests do not
// come here: they go to an E-CSCF and have their own answers (§5.2.10).
//
// A hop that sent any response, a 100 included, works: what failed is behind
// it, and registering again would not help. A 100 is sent for other requests
// than INVITE too (RFC 4320 §4.1), and an S-CSCF whose own next hop is silent
// then sends no final response (§4.2).
//
// A next hop that DNS does not resolve, or that is not in ims.core, keeps its
// 500: it is as likely our own fault, and the REGISTER would fail the same way.
func (p *PCSCF) scscfSilent(m *sip.Message, reg *registration, initial bool, dec proxy.Decision) proxy.Decision {
	set := p.cfg().SCSCFRestoration
	if !set.Enabled || dec.Reject != 0 {
		return dec
	}
	if initial && m.Method == "INVITE" {
		// "by unspecified means available to the P-CSCF": a working S-CSCF
		// sends 100 within 200 ms (RFC 3261 §17.2.1). Timer B (32 s) is
		// longer than a caller waits, and a call given up gets 487, not this.
		for i := range dec.Hops {
			dec.Hops[i].Wait = set.Wait
		}
	}
	method, callID := m.Method, m.Get("Call-ID")
	dec.Recover = func(last *sip.Message, heard bool) (*sip.Message, proxy.Decision, bool) {
		if last != nil || heard {
			return nil, proxy.Decision{}, false
		}
		p.log.Warn("S-CSCF does not answer; the phone is told to register again",
			"method", method, "reg", short(reg.token), "call_id", callID)
		d := dec
		d.Reject, d.Recover = 504, nil
		d.OnResponse = func(r *sip.Message, local bool) {
			if dec.OnResponse != nil {
				dec.OnResponse(r, local)
			}
			if local && r.StatusCode == 504 {
				p.registerAgain(r, reg, set.Reason)
			}
		}
		return nil, d, true
	}
	return dec
}

// registerAgain adds to a 504 what TS 24.229 §5.2.6.3.2A 3) asks for: the XML
// body of §7.6 and, in P-Asserted-Identity, our URI in the Path of the
// registration. The UE then starts an initial registration (§5.1.2A.1.6).
func (p *PCSCF) registerAgain(r *sip.Message, reg *registration, reason string) {
	r.Set("P-Asserted-Identity", "<"+p.pathURI(reg.token)+">")
	r.Set("Content-Type", contentType3GPP)
	r.Body = []byte(`<?xml version="1.0" encoding="UTF-8"?>` + "\n" +
		`<ims-3gpp version="1"><alternative-service><type>restoration</type><reason>` + html.EscapeString(reason) +
		`</reason><action>initial-registration</action></alternative-service></ims-3gpp>` + "\n")
}
