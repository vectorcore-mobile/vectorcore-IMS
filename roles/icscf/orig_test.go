package icscf

import (
	"errors"
	"strings"
	"testing"

	"vectorcore-ims/internal/cx"
	"vectorcore-ims/internal/proxy"
	"vectorcore-ims/internal/sip"
)

// An INVITE from an AS (the TAS) for a user of ours, to an outside number.
const origInvite = `INVITE tel:+15550009999 SIP/2.0
Via: SIP/2.0/UDP 198.51.100.10:5060;branch=z9hG4bK9
Max-Forwards: 69
Route: <sip:next.ims.example.net;lr>
From: <sip:+15550001111@ims.example.net>;tag=a
To: <tel:+15550009999>
Call-ID: orig1
CSeq: 1 INVITE
P-Asserted-Identity: <sip:+15550001111@ims.example.net>
P-Asserted-Identity: <tel:+15550001111>
P-Charging-Vector: icid-value=abc;orig-ioi="Type 3as.example.net"
P-Profile-Key: <sip:!.*!@ims.example.net>
Content-Length: 0

`

func origReq(t *testing.T, edit ...func(*sip.Message)) *proxy.Request {
	r := req(t, pcscf, origInvite, edit...)
	r.OwnRoute = "sip:icscf.ims.example.net;lr;orig"
	return r
}

// TS 24.229 §5.3.2.1A — LIR with Originating-Request for the served user; the
// S-CSCF as the topmost Route with "orig"; the icid kept; our type 3
// term-ioi in the responses to the AS.
func TestOriginating(t *testing.T) {
	h := &fakeHSS{lia: cx.Answer{Result: success, ServerName: s2}}
	i := newICSCF(t, h, func(s *Settings) { s.IOI = "ims.example.net" })
	r := origReq(t)
	d := i.Route(r)
	if d.Reject != 0 || len(d.Hops) != 1 {
		t.Fatalf("%+v", d)
	}
	if len(h.lir) != 1 || h.lir[0] != "sip:+15550001111@ims.example.net" || !h.lirOrig[0] || h.lirType[0] != nil {
		t.Errorf("LIR %v orig %v", h.lir, h.lirOrig)
	}
	hop := d.Hops[0]
	if strings.Join(hop.Route, ",") != "<"+s2+";lr;orig>,<sip:next.ims.example.net;lr>" || hop.RequestURI != "" ||
		hop.Dest.Addr.String() != "198.51.100.22:6060" {
		t.Errorf("hop %+v", hop)
	}
	if r.Msg.Get("P-Profile-Key") != "" || r.Msg.Get("P-Charging-Vector") != `icid-value=abc;orig-ioi="Type 3as.example.net"` {
		t.Errorf("request headers: %q %q", r.Msg.Get("P-Profile-Key"), r.Msg.Get("P-Charging-Vector"))
	}
	if i.Originating.Load() != 1 || i.Terminating.Load() != 0 {
		t.Error("count")
	}
	resp := parse(t, "SIP/2.0 200 OK\nP-Charging-Vector: icid-value=abc;orig-ioi=x;term-ioi=y\nP-Charging-Function-Addresses: ccf=192.0.2.50\nP-Profile-Key: <sip:x@y>\nContent-Length: 0\n\n")
	d.OnResponse(resp, false)
	if got := resp.Get("P-Charging-Vector"); got != `icid-value=abc;orig-ioi="Type 3as.example.net";term-ioi="Type 3ims.example.net"` {
		t.Errorf("response P-Charging-Vector %q", got)
	}
	if resp.Get("P-Profile-Key") != "" || resp.Get("P-Charging-Function-Addresses") == "" {
		t.Error("response headers")
	}
}

func TestOriginatingServedUser(t *testing.T) {
	for _, c := range []struct {
		name string
		edit func(*sip.Message)
		want string
	}{
		{"P-Served-User first", func(m *sip.Message) {
			m.Set("P-Served-User", "<sip:+15550003333@ims.example.net>;sescase=orig;regstate=reg")
		}, "sip:+15550003333@ims.example.net"},
		{"first P-Asserted-Identity", func(*sip.Message) {}, "sip:+15550001111@ims.example.net"},
		{"tel P-Asserted-Identity", func(m *sip.Message) { m.Set("P-Asserted-Identity", "<tel:+15550001111>") }, "tel:+15550001111"},
	} {
		h := &fakeHSS{lia: cx.Answer{Result: success, ServerName: s2}}
		newICSCF(t, h).Route(origReq(t, c.edit))
		if len(h.lir) != 1 || h.lir[0] != c.want {
			t.Errorf("%s: %v", c.name, h.lir)
		}
	}
	h := &fakeHSS{}
	if d := newICSCF(t, h).Route(origReq(t, func(m *sip.Message) { m.Del("P-Asserted-Identity") })); d.Reject != 403 || len(h.lir) != 0 {
		t.Errorf("no identity: %d", d.Reject)
	}
}

func TestOriginatingAnswers(t *testing.T) {
	// Capabilities: the capable S-CSCFs in turn, each with "orig".
	h := &fakeHSS{lia: cx.Answer{Result: cx.Result{Code: cx.UnregisteredService, Experimental: true},
		Capabilities: &cx.Capabilities{Mandatory: []uint32{2}}}}
	d := newICSCF(t, h).Route(origReq(t))
	if len(d.Hops) != 2 || d.Hops[0].Route[0] != "<"+s2+";lr;orig>" || d.Hops[1].Route[0] != "<"+s3+";lr;orig>" {
		t.Errorf("capabilities: %+v", d.Hops)
	}
	// TS 29.229 §6.3.59 — the AS hosting a PSI: no "orig".
	h = &fakeHSS{lia: cx.Answer{Result: success, ServerName: s1, PSIDirect: true}}
	if d := newICSCF(t, h).Route(origReq(t)); len(d.Hops) != 1 || d.Hops[0].Route[0] != "<"+s1+";lr>" {
		t.Errorf("PSI: %+v", d.Hops)
	}
	// A request without P-Charging-Vector gets an icid; without ims.ioi the
	// response's P-Charging-Vector is left alone.
	r := origReq(t, func(m *sip.Message) { m.Del("P-Charging-Vector") })
	d = newICSCF(t, &fakeHSS{lia: cx.Answer{Result: success, ServerName: s2}}).Route(r)
	if !hasICID(r.Msg.Get("P-Charging-Vector")) {
		t.Error("no icid added")
	}
	resp := parse(t, "SIP/2.0 180 Ringing\nP-Charging-Vector: icid-value=abc\nContent-Length: 0\n\n")
	d.OnResponse(resp, false)
	if resp.Get("P-Charging-Vector") != "icid-value=abc" {
		t.Error("response changed without ims.ioi")
	}
	for _, c := range []struct {
		name string
		a    cx.Answer
		err  error
		want int
	}{
		{"unknown", cx.Answer{Result: cx.Result{Code: cx.UserUnknown, Experimental: true}}, nil, 404},
		{"no answer", cx.Answer{}, errNoHSS, 500},
		{"none capable", cx.Answer{Result: success, Capabilities: &cx.Capabilities{Mandatory: []uint32{9}}}, nil, 500},
	} {
		if d := newICSCF(t, &fakeHSS{lia: c.a, err: c.err}).Route(origReq(t)); d.Reject != c.want {
			t.Errorf("%s: %d", c.name, d.Reject)
		}
	}
}

func TestIsType3(t *testing.T) {
	for v, want := range map[string]bool{`"Type 3as.example.net"`: true, `"Type 1x"`: false, `"Type 3"`: false, "Type3x": false, "": false} {
		if isType3(v) != want {
			t.Errorf("%q", v)
		}
	}
}

var errNoHSS = errors.New("timeout")
