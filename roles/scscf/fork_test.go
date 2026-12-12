package scscf

import (
	"testing"
	"testing/synctest"
	"time"

	"vectorcore-ims/internal/sip"
)

// addContact gives the registration a second contact behind the same P-CSCF.
// No registration gives a public identity several contacts yet (see the OPEN
// in routing.go, toContacts).
func (r *rig) addContact(uri string, q float64) {
	r.t.Helper()
	sub := r.s.subs[private]
	sub.mu.Lock()
	defer sub.mu.Unlock()
	reg := sub.regs[public]
	b := *reg.bindings[0]
	b.contact = sip.NameAddr{URI: uri}
	b.q, b.timer, b.expires = q, nil, time.Now().Add(time.Hour)
	reg.bindings = append(reg.bindings, &b)
}

// TS 24.229 §5.4.3.3 step 10 a), RFC 3261 §16.6 — several contacts: equal q
// in parallel, higher q first, one only with "no-fork" (RFC 3841 §9.1).
func TestTerminatingFork(t *testing.T) {
	const ue2 = "sip:198.51.100.78:5060"
	term := "<sip:scscf.ims.example.net:6060;lr>"
	ruri := "sip:+15550100@ims.example.net;user=phone"
	for name, tc := range map[string]struct {
		q1, q2 float64
		extra  []string
		want   []string // Request-URIs sent at once
		mb     string
	}{
		"parallel":      {0, 0, nil, []string{ue, ue2}, "30"},
		"by q":          {0.5, 1, nil, []string{ue2}, "60"},
		"no-fork":       {0, 0, []string{"Request-Disposition", "no-fork"}, []string{ue}, "60"},
		"no-fork by q":  {0.5, 1, []string{"Request-Disposition", "proxy, no-fork"}, []string{ue2}, "60"},
		"one wave by q": {1, 1, nil, []string{ue, ue2}, "30"},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := newRig(t)
				r.registered("c1", ue)
				r.s.subs[private].regs[public].bindings[0].q = tc.q1
				r.addContact(ue2, tc.q2)
				r.requests()
				fwd, code := r.deliver(icscf, r.invite(ruri, term, "<sip:+15550199@ims.example.net>", tc.extra...))
				if code != 0 || len(fwd) != len(tc.want) {
					t.Fatalf("code %d, %d forwarded", code, len(fwd))
				}
				for i, f := range fwd {
					if f.m.RequestURI != tc.want[i] || f.dest.Addr != pcscf || f.m.Get("Max-Breadth") != tc.mb {
						t.Errorf("%d: %s to %s, Max-Breadth %q", i, f.m.RequestURI, f.dest.Addr, f.m.Get("Max-Breadth"))
					}
				}
			})
		})
	}
}
