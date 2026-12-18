package cx

import (
	"reflect"
	"testing"
	"time"

	"vectorcore-ims/internal/diameter/codec"
)

func sampleInfo() RestorationInfo {
	return RestorationInfo{Private: "a@x", Scheme: AKAScheme, Expires: time.Unix(1_800_000_000, 0), Contacts: []RestoredContact{{
		Path: "<sip:t@p.x;lr>, <sip:q.x;lr>", Contact: "<sip:192.0.2.1:5060>;+g.3gpp.smsip", CSeq: 7, CallID: "c1",
		UE:    &RestoredSubscription{CallID: "s1", From: "<sip:a@x>;tag=1", To: "<sip:a@x>;tag=2", RecordRoute: "<sip:p.x;lr>", Contact: "<sip:192.0.2.1:5060>"},
		PCSCF: &RestoredSubscription{CallID: "s2", From: "<sip:p.x>;tag=3", To: "<sip:a@x>;tag=4", Contact: "<sip:t@p.x>"}}}}
}

// TS 29.229 §6.3.46 to §6.3.52, §6.3.70, §6.3.71, table 6.3.1, §7.2.1.
func TestRestorationInfo(t *testing.T) {
	want := sampleInfo()
	f := &fake{answer: func(r *codec.Message) *codec.Message { // the HSS sends back what it got
		return codec.NewAnswer(r).Add(experimental(InAssignmentType), r.FindAVP(avpRestorationInfo, gpp)).Build()
	}}
	c := client(t, f)
	a, err := c.ServerAssignment(AssignRequest{Public: []string{"sip:a@x"}, Private: "a@x", ServerName: "sip:s",
		Type: AssignRegistration, IMSRestoration: true, Info: &want})
	if err != nil || len(a.Info) != 1 || !reflect.DeepEqual(a.Info[0], want) {
		t.Fatalf("%v: %+v", err, a.Info)
	}
	x := f.got.FindAVP(avpRestorationInfo, gpp)
	if x.Flags&codec.FlagMandatory != 0 {
		t.Error("SCSCF-Restoration-Info has the M bit")
	}
	sf := f.got.FindAVP(avpSupportedFeatures, gpp)
	list, _ := codec.DecodeGrouped(sf)
	if sf == nil || sf.Flags&codec.FlagMandatory == 0 || len(list) != 3 {
		t.Fatal("Supported-Features")
	}
	if v, _ := list[2].Uint32(); v != 1<<2 {
		t.Errorf("Feature-List %b", v)
	}
}

// §7.2.1 — an HSS without the feature refuses; the request goes again without it.
func TestRestorationUnsupported(t *testing.T) {
	info := sampleInfo()
	for name, refusal := range map[string]*codec.AVP{"feature": experimental(featureUnsupported), "AVP": u32(codec.CodeResultCode, 0, avpUnsupported)} {
		n := 0
		f := &fake{answer: func(r *codec.Message) *codec.Message {
			n++
			if r.FindAVP(avpSupportedFeatures, gpp) != nil {
				return codec.NewAnswer(r).Add(refusal).Build()
			}
			return codec.NewAnswer(r).Add(u32(codec.CodeResultCode, 0, 2001)).Build()
		}}
		a, err := client(t, f).ServerAssignment(AssignRequest{Type: AssignRegistration, IMSRestoration: true, Info: &info})
		if err != nil || !a.Result.Success() || n != 2 || f.got.FindAVP(avpRestorationInfo, gpp) != nil {
			t.Errorf("%s: %v %v after %d requests", name, err, a.Result, n)
		}
	}
}

// RFC 6733 §4.3.1 — Time, on both sides of 2036.
func TestTime(t *testing.T) {
	if b := timeData(time.Unix(0, 0)); b[0] != 0x83 || b[1] != 0xaa || b[2] != 0x7e || b[3] != 0x80 {
		t.Errorf("1970: %x", b)
	}
	for _, v := range []int64{1_800_000_000, 2_085_978_495, 2_085_978_496, 2_200_000_000} {
		if got := parseTime(timeData(time.Unix(v, 0))).Unix(); got != v {
			t.Errorf("%d read as %d", v, got)
		}
	}
	if !parseTime([]byte{1}).IsZero() {
		t.Error("short value read")
	}
}

func FuzzRestorationInfo(f *testing.F) {
	i := sampleInfo()
	x, _ := i.avp()
	f.Add(x.Data)
	f.Fuzz(func(t *testing.T, b []byte) {
		m := &codec.Message{AVPs: []*codec.AVP{codec.NewOctetString(avpRestorationInfo, gpp, 0, b)}}
		for _, i := range restorationInfos(m) {
			if i.Private == "" || len(i.Contacts) == 0 {
				t.Error("unusable information returned")
			}
			if _, err := i.avp(); err != nil {
				t.Error(err)
			}
		}
	})
}
