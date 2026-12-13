package icscf

import (
	"errors"
	"strings"
	"testing"

	"vectorcore-ims/internal/cx"
	"vectorcore-ims/internal/proxy"
	"vectorcore-ims/internal/sip"
)

var success = cx.Result{Code: 2001}

func response(t *testing.T, code int) *sip.Message {
	return parse(t, "SIP/2.0 "+map[int]string{302: "302 Moved", 403: "403 Forbidden", 480: "480 Unavailable", 500: "500 Error"}[code]+"\nContent-Length: 0\n\n")
}

// TS 24.229 §5.3.1.3 — the assigned S-CSCF fails a REGISTER: a UAR with
// REGISTRATION_AND_CAPABILITIES, then another S-CSCF with "scscf-reselection".
func TestReselectRegister(t *testing.T) {
	route := func(h *fakeHSS, restoration bool) (*ICSCF, proxy.Decision) {
		i := newICSCF(t, h, func(s *Settings) { s.Restoration = restoration })
		return i, i.Route(req(t, pcscf, register))
	}
	assigned := cx.Answer{Result: cx.Result{Code: cx.SubsequentRegistration, Experimental: true}, ServerName: s2}

	// No Authorization and no restoration: not allowed (mayReselect).
	if _, d := route(&fakeHSS{uaa: assigned}, false); d.Recover != nil {
		t.Error("Recover without the §5.3.1.3 conditions")
	}

	h := &fakeHSS{uaa: assigned, uaaCaps: cx.Answer{Result: success}}
	i, d := route(h, true)
	if d.Recover == nil {
		t.Fatal("no Recover")
	}
	if _, _, ok := d.Recover(response(t, 403), false); ok || len(h.uar) != 1 {
		t.Error("403 is not a reason to reselect")
	}
	for _, last := range []*sip.Message{nil, response(t, 480), response(t, 302)} {
		m, next, ok := d.Recover(last, false)
		if !ok || m == nil || next.Reject != 0 {
			t.Fatalf("%v: %+v", last, next)
		}
		re := ";scscf-reselection"
		if got := strings.Join(uris(next), " "); got != s1+re+" "+s3+re {
			t.Errorf("reselected %s", got)
		}
		if next.NoAnswer != 504 || !next.TryNext(480) || next.Hops[0].Timeout == 0 {
			t.Errorf("decision %+v", next)
		}
	}
	q := h.uar[len(h.uar)-1]
	if q.Type != cx.RegistrationAndCapabilities || q.Public != h.uar[0].Public || q.Private != h.uar[0].Private || q.Visited != h.uar[0].Visited {
		t.Errorf("UAR %+v", q)
	}
	if i.Reselections.Load() != 3 {
		t.Errorf("count %d", i.Reselections.Load())
	}

	for _, c := range []struct {
		name   string
		caps   cx.Answer
		err    error
		ok     bool
		reject int
	}{
		{"no answer", cx.Answer{}, errors.New("timeout"), true, 480},
		{"refused", cx.Answer{Result: cx.Result{Code: 5003}}, nil, true, 403},
		{"HSS without restoration", assigned, nil, false, 0},
		{"none capable", cx.Answer{Result: success, Capabilities: &cx.Capabilities{Mandatory: []uint32{4}}}, nil, true, 600},
		{"only the failed one", cx.Answer{Result: success, Capabilities: &cx.Capabilities{Names: []string{"sip:198.51.100.22:6060"}}}, nil, false, 0},
	} {
		_, d := route(&fakeHSS{uaa: assigned, uaaCaps: c.caps, capsErr: c.err}, true)
		if _, next, ok := d.Recover(nil, false); ok != c.ok || next.Reject != c.reject {
			t.Errorf("%s: %v %d", c.name, ok, next.Reject)
		}
	}
}

// TS 24.229 §5.3.2.2 first case, TS 23.380 §4.3.3 — the assigned S-CSCF does
// not answer a terminating request.
func TestReselectTerminating(t *testing.T) {
	bob := func(m *sip.Message) { m.RequestURI = "sip:bob@ims.example.net" }
	assigned := cx.Answer{Result: success, ServerName: s2}
	if d := newICSCF(t, &fakeHSS{lia: assigned}).Route(req(t, pcscf, invite, bob)); d.Recover != nil {
		t.Error("Recover without restoration")
	}
	restore := func(s *Settings) { s.Restoration = true }
	psi := assigned
	psi.PSIDirect = true
	if d := newICSCF(t, &fakeHSS{lia: psi}, restore).Route(req(t, pcscf, invite, bob)); d.Recover != nil {
		t.Error("Recover for PSI direct routing")
	}

	h := &fakeHSS{lia: assigned, liaCaps: cx.Answer{Result: success, Capabilities: &cx.Capabilities{Mandatory: []uint32{1}}}}
	i := newICSCF(t, h, restore)
	r := req(t, pcscf, invite, bob)
	d := i.Route(r)
	if d.Recover == nil {
		t.Fatal("no Recover")
	}
	if _, _, ok := d.Recover(response(t, 500), false); ok {
		t.Error("an answer is not a reason to reselect")
	}
	if _, _, ok := d.Recover(nil, true); ok {
		t.Error("a provisional response is an answer")
	}
	if len(h.lir) != 1 {
		t.Fatal("LIR sent")
	}
	m, next, ok := d.Recover(nil, false)
	if !ok || m == r.Msg || len(next.Hops) != 1 {
		t.Fatalf("%v %+v", ok, next)
	}
	if typ := h.lirType[1]; typ == nil || *typ != cx.RegistrationAndCapabilities || h.lir[1] != "sip:bob@ims.example.net" {
		t.Errorf("LIR %v %v", h.lir[1], typ)
	}
	hop := next.Hops[0]
	if hop.RequestURI != "sip:bob@ims.example.net;scscf-reselection" || len(hop.Route) != 1 || hop.Route[0] != "<"+s1+";lr>" {
		t.Errorf("hop %+v", hop)
	}
	if m.RequestURI != "sip:bob@ims.example.net" || i.Reselections.Load() != 1 {
		t.Error("request or count")
	}

	for _, c := range []struct {
		name string
		caps cx.Answer
		err  error
	}{
		{"no answer", cx.Answer{}, errors.New("timeout")},
		{"AS of a PSI", cx.Answer{Result: cx.Result{Code: 5012}}, nil},
		{"HSS without restoration", assigned, nil},
		{"only the failed one", cx.Answer{Result: success, Capabilities: &cx.Capabilities{Mandatory: []uint32{3}}}, nil},
	} {
		d := newICSCF(t, &fakeHSS{lia: assigned, liaCaps: c.caps, capsErr: c.err}, restore).Route(req(t, pcscf, invite, bob))
		if _, _, ok := d.Recover(nil, false); ok {
			t.Errorf("%s: reselected", c.name)
		}
	}
}

func TestWithout(t *testing.T) {
	list := []string{"sip:A.example:5060", "sip:a.example", "sip:b.example", "sip:u@a.example"}
	if got := strings.Join(without(list, "sip:a.example"), " "); got != "sip:A.example:5060 sip:b.example sip:u@a.example" {
		t.Error(got)
	}
	if got := strings.Join(without(list, "sip:a.EXAMPLE:5060"), " "); got != "sip:a.example sip:b.example sip:u@a.example" {
		t.Error(got)
	}
}
