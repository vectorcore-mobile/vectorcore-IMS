package cx

import (
	"bytes"
	"testing"

	"vectorcore-ims/internal/diameter/codec"
)

func item(list ...*codec.AVP) *codec.AVP {
	g, _ := codec.NewGrouped(avpAuthDataItem, gpp, codec.FlagMandatory, list)
	return g
}

func oct(code uint32, b []byte) *codec.AVP {
	return codec.NewOctetString(code, gpp, codec.FlagMandatory, b)
}

// TS 29.229 §6.1.7, §6.1.8; TS 29.228 tables 6.3.1, 6.3.2, 6.3.5.
func TestMAR(t *testing.T) {
	randautn := bytes.Repeat([]byte{1}, 32)
	f := &fake{answer: func(r *codec.Message) *codec.Message {
		return codec.NewAnswer(r).Add(u32(codec.CodeResultCode, 0, 2001), str(codec.CodeOriginHost, 0, "hss1"),
			item(u32(avpItemNumber, gpp, 2), str(avpAuthScheme, gpp, AKAScheme), oct(avpAuthenticate, bytes.Repeat([]byte{2}, 32))),
			item(u32(avpItemNumber, gpp, 1), str(avpAuthScheme, gpp, AKAScheme), oct(avpAuthenticate, randautn),
				oct(avpAuthorization, []byte("xres")), oct(avpConfidentiality, []byte("ck")), oct(avpIntegrity, []byte("ik")))).Build()
	}}
	c := client(t, f)
	a, err := c.MultimediaAuth(AuthRequest{Public: "sip:a@x", Private: "a@x", ServerName: "sip:scscf.x", Items: 1, Scheme: AKAScheme})
	if err != nil || !a.Result.Success() || a.HSS != "hss1" || len(a.Vectors) != 2 {
		t.Fatalf("%+v %v", a, err)
	}
	v := a.Vectors[0]
	if v.Item != 1 || string(v.XRES) != "xres" || string(v.CK) != "ck" || string(v.IK) != "ik" || !bytes.Equal(v.RAND(), randautn[:16]) {
		t.Errorf("first vector: %+v", v)
	}
	m := f.got
	if m.Header.CommandCode != cmdMA || val(t, m, codec.CodeUserName, 0) != "a@x" || val(t, m, avpPublicIdentity, gpp) != "sip:a@x" ||
		val(t, m, avpServerName, gpp) != "sip:scscf.x" || m.FindAVP(codec.CodeDestinationHost, 0) != nil {
		t.Error("request fields")
	}
	if n, _ := m.FindAVP(avpNumberAuthItems, gpp).Uint32(); n != 1 {
		t.Error("items")
	}
	list, _ := codec.DecodeGrouped(m.FindAVP(avpAuthDataItem, gpp))
	if len(list) != 1 || string(list[0].Data) != AKAScheme {
		t.Error("auth data item: only the scheme without a resync")
	}
	// Resync after a synchronisation failure, to the HSS that answered.
	c.MultimediaAuth(AuthRequest{Public: "sip:a@x", Private: "a@x", ServerName: "s", Items: 1, Scheme: AKAScheme, Resync: []byte("randauts"), HSS: "hss1"})
	list, _ = codec.DecodeGrouped(f.got.FindAVP(avpAuthDataItem, gpp))
	if len(list) != 2 || string(list[1].Data) != "randauts" || val(t, f.got, codec.CodeDestinationHost, 0) != "hss1" {
		t.Error("resync request")
	}
	if (Vector{RANDAUTN: []byte{1, 2}}).RAND() != nil {
		t.Error("short SIP-Authenticate accepted")
	}
}

// TS 29.229 §6.1.3, §6.1.4; TS 29.228 tables 6.1.2.1, 6.1.2.2.
func TestSAR(t *testing.T) {
	assoc, _ := codec.NewGrouped(avpAssociatedIDs, gpp, 0, []*codec.AVP{str(codec.CodeUserName, 0, "b@x")})
	f := &fake{answer: func(r *codec.Message) *codec.Message {
		return codec.NewAnswer(r).Add(experimental(2001), str(codec.CodeOriginHost, 0, "hss1"), str(codec.CodeUserName, 0, "a@x"),
			oct(avpUserData, []byte("<x/>")), assoc).Build()
	}}
	c := client(t, f)
	a, err := c.ServerAssignment(AssignRequest{Public: []string{"sip:a@x"}, Private: "a@x", ServerName: "sip:s", Type: AssignRegistration, HSS: "hss1"})
	if err != nil || a.Result != (Result{2001, true}) || a.Private != "a@x" || string(a.UserData) != "<x/>" || a.HSS != "hss1" ||
		len(a.Associated) != 1 || a.Associated[0] != "b@x" {
		t.Fatalf("%+v %v", a, err)
	}
	m := f.got
	if typ, _ := m.FindAVP(avpAssignmentType, gpp).Uint32(); typ != 1 {
		t.Error("type")
	}
	if have, _ := m.FindAVP(avpDataAvailable, gpp).Uint32(); have != 0 {
		t.Error("data available")
	}
	if val(t, m, codec.CodeDestinationHost, 0) != "hss1" || val(t, m, avpServerName, gpp) != "sip:s" {
		t.Error("request fields")
	}
	if m.FindAVP(avpSARFlags, gpp) != nil || m.FindAVP(avpSupportedFeatures, gpp) != nil {
		t.Error("restoration AVPs without restoration")
	}
	// TS 23.380 §5.4.2.1 step 4 — P-CSCF Restoration Indication, with the feature.
	c.ServerAssignment(AssignRequest{Public: []string{"sip:a@x"}, Private: "a@x", ServerName: "sip:s", Type: UnregisteredUser, Restoration: true})
	if fl := f.got.FindAVP(avpSARFlags, gpp); fl == nil || fl.Flags&codec.FlagMandatory != 0 {
		t.Error("SAR-Flags missing or M set")
	} else if v, _ := fl.Uint32(); v != 1 {
		t.Errorf("SAR-Flags %d", v)
	}
	sf := f.got.FindAVP(avpSupportedFeatures, gpp)
	if sf == nil || sf.Flags&codec.FlagMandatory == 0 {
		t.Fatal("Supported-Features missing or M not set")
	}
	kids, _ := codec.DecodeGrouped(sf)
	var id, list uint32
	for _, k := range kids {
		switch k.Code {
		case avpFeatureListID:
			id, _ = k.Uint32()
		case avpFeatureList:
			list, _ = k.Uint32()
		}
	}
	if id != 1 || list != 8 {
		t.Errorf("Supported-Features: list %d, features %#x", id, list)
	}
	// Timeout deregistration by private identity only.
	c.ServerAssignment(AssignRequest{Private: "a@x", ServerName: "sip:s", Type: TimeoutDeregistration, HaveData: true})
	if f.got.FindAVP(avpPublicIdentity, gpp) != nil {
		t.Error("public identity sent")
	}
	if _, err := client(t, &fake{}).ServerAssignment(AssignRequest{}); err != ErrNoAnswer {
		t.Error(err)
	}
}
