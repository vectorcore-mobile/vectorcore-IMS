package cx

import (
	"bytes"
	"testing"

	"vectorcore-ims/internal/diameter/codec"
)

type fakeServer struct {
	t    *Termination
	p    *Push
	ta   TerminationAnswer
	pres Result
}

func (f *fakeServer) Terminate(t Termination) TerminationAnswer { f.t = &t; return f.ta }
func (f *fakeServer) Push(p Push) Result                        { f.p = &p; return f.pres }

func rtr(avps ...*codec.AVP) *codec.Message {
	return codec.NewRequest(cmdRT, AppID).Add(str(codec.CodeSessionID, 0, "hss;1;rtr")).Add(avps...).Build()
}

func reason(code Reason, info string) *codec.AVP {
	list := []*codec.AVP{u32(avpReasonCode, gpp, uint32(code))}
	if info != "" {
		list = append(list, codec.NewString(avpReasonInfo, gpp, 0, info))
	}
	g, _ := codec.NewGrouped(avpDeregReason, gpp, codec.FlagMandatory, list)
	return g
}

func associatedIDs(names ...string) *codec.AVP {
	var list []*codec.AVP
	for _, n := range names {
		list = append(list, str(codec.CodeUserName, 0, n))
	}
	g, _ := codec.NewGrouped(avpAssociatedIDs, gpp, 0, list)
	return g
}

// TS 29.229 §6.1.9, §6.1.10; TS 29.228 tables 6.1.3.1, 6.1.3.2.
func TestRTR(t *testing.T) {
	c := client(t, &fake{})
	f := &fakeServer{ta: TerminationAnswer{Result: Result{Code: codec.DiameterSuccess}, Deregistered: []string{"b@x"}}}
	c.Serve(f)
	proxy, _ := codec.NewGrouped(codec.CodeProxyInfo, 0, codec.FlagMandatory, []*codec.AVP{str(280, 0, "dra")})
	ans := c.Handle(rtr(str(codec.CodeUserName, 0, "a@x"), associatedIDs("a@x", "b@x"),
		str(avpPublicIdentity, gpp, "sip:+1555@x"), str(avpPublicIdentity, gpp, "tel:+1555"),
		reason(ServerChange, "move"), proxy))
	if f.t == nil || f.t.Private != "a@x" || len(f.t.Associated) != 1 || f.t.Associated[0] != "b@x" ||
		len(f.t.Public) != 2 || f.t.Reason != ServerChange || f.t.Info != "move" {
		t.Fatalf("parsed %+v", f.t)
	}
	if ans == nil || ans.Header.CommandCode != cmdRT || ans.Header.Flags&codec.FlagRequest != 0 ||
		val(t, ans, codec.CodeSessionID, 0) != "hss;1;rtr" || val(t, ans, codec.CodeOriginHost, 0) != "icscf.ims.example.net" {
		t.Fatalf("answer %+v", ans)
	}
	if r := result(ans); r.Code != codec.DiameterSuccess || r.Experimental {
		t.Errorf("result %v", r)
	}
	if ans.FindAVP(codec.CodeVendorSpecificApplicationID, 0) == nil || ans.FindAVP(codec.CodeProxyInfo, 0) == nil {
		t.Error("Vendor-Specific-Application-Id or Proxy-Info missing")
	}
	g := ans.FindAVP(avpAssociatedIDs, gpp)
	if g == nil || g.Flags&codec.FlagMandatory != 0 {
		t.Fatal("Associated-Identities missing or M set")
	}
	list, _ := codec.DecodeGrouped(g)
	if len(list) != 2 {
		t.Errorf("Associated-Identities: %d entries", len(list))
	}
	if c.RTRs.Load() != 1 {
		t.Error("RTR not counted")
	}
}

// One private identity deregistered: no Associated-Identities; a missing
// Deregistration-Reason: DIAMETER_MISSING_AVP; nothing to serve: UNABLE_TO_COMPLY.
func TestRTRErrors(t *testing.T) {
	c := client(t, &fake{})
	if r := result(c.Handle(rtr(str(codec.CodeUserName, 0, "a@x"), reason(PermanentTermination, "")))); r.Code != codec.DiameterUnableToComply {
		t.Errorf("no server: %v", r)
	}
	f := &fakeServer{ta: TerminationAnswer{Result: Result{Code: codec.DiameterSuccess}}}
	c.Serve(f)
	ans := c.Handle(rtr(str(codec.CodeUserName, 0, "a@x"), reason(PermanentTermination, "")))
	if ans.FindAVP(avpAssociatedIDs, gpp) != nil {
		t.Error("Associated-Identities with one private identity")
	}
	if r := result(c.Handle(rtr(str(codec.CodeUserName, 0, "a@x")))); r.Code != codeMissingAVP {
		t.Errorf("no reason: %v", r)
	}
	if r := result(c.Handle(rtr(reason(PermanentTermination, "")))); r.Code != codeMissingAVP {
		t.Errorf("no User-Name: %v", r)
	}
	if c.Handle(codec.NewRequest(cmdUA, AppID).Build()) != nil {
		t.Error("answered a request that is not ours")
	}
}

// TS 29.229 §6.1.11, §6.1.12; TS 29.228 table 6.2.2.1.1 — a Cx error goes in
// Experimental-Result.
func TestPPR(t *testing.T) {
	c := client(t, &fake{})
	f := &fakeServer{pres: Result{Code: UserUnknown, Experimental: true}}
	c.Serve(f)
	ans := c.Handle(codec.NewRequest(cmdPP, AppID).Add(str(codec.CodeSessionID, 0, "s"), str(codec.CodeUserName, 0, "a@x"),
		codec.NewOctetString(avpUserData, gpp, codec.FlagMandatory, []byte("<x/>"))).Build())
	if f.p == nil || f.p.Private != "a@x" || string(f.p.UserData) != "<x/>" || f.p.Charging || f.p.SIPAuth {
		t.Fatalf("parsed %+v", f.p)
	}
	if r := result(ans); r.Code != UserUnknown || !r.Experimental || ans.FindAVP(codec.CodeResultCode, 0) != nil {
		t.Errorf("result %v", r)
	}
}

func FuzzServerParse(f *testing.F) {
	for _, m := range []*codec.Message{
		rtr(str(codec.CodeUserName, 0, "a@x"), associatedIDs("b@x"), str(avpPublicIdentity, gpp, "sip:a@x"), reason(ServerChange, "x")),
		codec.NewRequest(cmdPP, AppID).Add(str(codec.CodeUserName, 0, "a@x"), codec.NewOctetString(avpUserData, gpp, 0, []byte("<x/>"))).Build(),
	} {
		b, _ := m.Encode()
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		m, err := codec.DecodeMessage(bytes.NewReader(b), 1<<16)
		if err != nil {
			return
		}
		if r, err := ParseTermination(m); err == nil && r.Private == "" {
			t.Fatal("RTR without User-Name accepted")
		}
		if p, err := ParsePush(m); err == nil && p.Private == "" {
			t.Fatal("PPR without User-Name accepted")
		}
	})
}
