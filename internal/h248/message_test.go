package h248

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

// A gateway registering with ServiceChange in short tokens, with a comment,
// written by hand from the Annex B.2 ABNF; the profile is TS 29.332 table
// A.1/1's.
const register = `!/2 [192.0.2.10]:2944 ; IM-MGW
T=1{C=-{SC=ROOT{SV{MT=RS,RE="901 Cold Boot",V=2,PF=threegimscsiw/7,AD=2944}}}}`

const call = `MEGACO/2 <mgc.example>:2944
Transaction = 7 {
  Context = $ {
    Add = TDM/1/5 { Media { Stream = 1 { LocalControl { Mode = SendReceive } } } },
    Add = $ {
      Media { Stream = 1 {
        LocalControl { Mode = ReceiveOnly, nt/jit = 40 },
        Local {
v=0
c=IN IP4 $
m=audio $ RTP/AVP 0 8
a=x:{braces\}
        }
      } },
      Events = 22 { g/sc, nt/qualert { th = [10:20] } },
      Signals { SL = 3 { cg/rt { SY = TO, DR = 300, NC = { TO, IBE } } } }
    }
  }
}
Reply = 9 { IA, Context = 12 { Notify = TDM/1/5 }, Context = 13 }
Pending = 10 { }
TransactionResponseAck { 1-3, 8 }`

func TestParse(t *testing.T) {
	m, err := Parse([]byte(register))
	if err != nil {
		t.Fatal(err)
	}
	if m.Version != 2 || m.MID != "[192.0.2.10]:2944" || len(m.Transactions) != 1 {
		t.Fatalf("%+v", m)
	}
	tr := m.Transactions[0]
	a := tr.Actions[0]
	c := a.Commands[0]
	if tr.Kind != Request || tr.ID != 1 || a.Context != NullContext || !c.Type.Is("ServiceChange") || c.Terms[0] != "ROOT" {
		t.Fatalf("%+v %+v %+v", tr, a, c)
	}
	sv := c.Desc[0]
	if !sv.Is(ServicesToken) || sv.Find(MethodToken).Value != "RS" || sv.Find(ReasonToken).Value != "901 Cold Boot" ||
		!sv.Find(ReasonToken).Quoted || sv.Find(ServiceChangeAddressToken).Value != "2944" || sv.Find(ProfileToken).Value != "threegimscsiw/7" {
		t.Fatalf("%+v", sv)
	}

	m, err = Parse([]byte(call))
	if err != nil {
		t.Fatal(err)
	}
	if m.MID != "<mgc.example>:2944" || len(m.Transactions) != 4 {
		t.Fatalf("%+v", m)
	}
	add := m.Transactions[0].Actions[0].Commands[1]
	if m.Transactions[0].Actions[0].Context != Choose || add.Terms[0] != "$" {
		t.Fatalf("%+v", add)
	}
	st := add.Desc[0].Find(StreamToken)
	local := st.Find(LocalToken)
	if !local.IsRaw || local.Raw != "v=0\nc=IN IP4 $\nm=audio $ RTP/AVP 0 8\na=x:{braces}" {
		t.Fatalf("%q", local.Raw)
	}
	if jit := st.Find(LocalControlToken).FindName("nt/jit"); jit.Value != "40" {
		t.Fatalf("%+v", jit)
	}
	ev := add.Desc[1]
	if th := ev.FindName("nt/qualert").FindName("th"); th.Kind != ':' || !reflect.DeepEqual(th.List, []string{"10", "20"}) {
		t.Fatalf("%+v", th)
	}
	nc := add.Desc[2].Find(SignalListToken).FindName("cg/rt").Find(NotifyCompletionToken)
	if nc.Kind != '{' || len(nc.List) != 2 {
		t.Fatalf("%+v", nc)
	}
	r := m.Transactions[1]
	if r.Kind != Reply || !r.ImmAck || len(r.Actions) != 2 || r.Actions[0].Context != 12 || len(r.Actions[1].Commands) != 0 {
		t.Fatalf("%+v", r)
	}
	if p := m.Transactions[2]; p.Kind != Pending || p.ID != 10 {
		t.Fatalf("%+v", p)
	}
	if k := m.Transactions[3]; k.Kind != ResponseAck || !reflect.DeepEqual(k.Acks, [][2]uint32{{1, 3}, {8, 8}}) {
		t.Fatalf("%+v", k)
	}
}

func TestRoundTrip(t *testing.T) {
	for _, s := range []string{register, call,
		"!/2 [2001:db8::1]:2944 P=4{ER=430{\"Unknown TerminationID\"}}",
		"!/2 MTP{0000a002} ER=402{}",
		`!/2 mg1 T=3{C=*{O-W-AV=*{AT{M}}}}`,
		`!/2 mg1 T=4{C=1{TP{a,b,OW,ST=1},PR=3,EG,MF=[a,b]{DM=dp{(0|xx.)},E=1{dd/ce{DM={[1-3]x}}}}}}`,
		`!/2 mg1 T=5{C=1{N=a{OE=7{20261221T10101010:al/of{init=False},g/sc{ x # 3, y > "q r" }}}}}`,
		`AU=0x00000001:0x00000002:0x000000000000000000000000 !/2 mg1 SM=6/1/END`,
	} {
		m, err := Parse([]byte(s))
		if err != nil {
			t.Fatalf("%s: %v", s, err)
		}
		b, err := Encode(m)
		if err != nil {
			t.Fatalf("%s: %v", s, err)
		}
		m2, err := Parse(b)
		if err != nil {
			t.Fatalf("%s: %v", b, err)
		}
		if !reflect.DeepEqual(m, m2) {
			t.Errorf("differs:\n%s\n%s", s, b)
		}
	}
}

func TestParseErrors(t *testing.T) {
	for _, s := range []string{
		"",
		"MEGACO/2",
		"MEGACO/123 mg T=1{C=-{N=a{}}}",
		"MEGACO/2 mg",                          // no transactions
		"MEGACO/2 mg T=1{C=-{MF=a{M{L{v=0}}}}", // missing }
		"MEGACO/2 mg T=1{C=-{MF=a{M{O{MO=SR},}}}}",                 // comma before }: H.248.1 I.1.1 example 3 has one
		"MEGACO/2 mg T=1{C=0{MF=a}}",                               // context 0 is reserved
		"MEGACO/2 mg T=1{C=4294967294{MF=a}}",                      // so is 0xFFFFFFFE
		"MEGACO/2 mg T=4294967296{C=1{MF=a}}",                      // more than 32 bits
		"MEGACO/2 mg T=1{C=1{}}",                                   // a request needs something
		"MEGACO/2 mg T=1{C=1{MF=[a]}}",                             // list of one
		"MEGACO/2 mg T=1{C=1{MF=a,PR=1}}",                          // properties before commands
		"MEGACO/2 mg T=1{C=1{O-PR=1}}",                             // prefix on a property
		"MEGACO/2 mg T=1{ER=1{}}",                                  // errors are in replies
		"MEGACO/2 mg P=1{C=1{ER=1{},MF=a}}",                        // nothing after the error
		"MEGACO/2 mg P=1{ER=12345{}}",                              // 1*4 DIGIT
		"MEGACO/2 mg P=1{ER=1{x}}",                                 // text must be quoted
		"MEGACO/2 mg PN=1{C=1}",                                    // pending is empty
		"MEGACO/2 mg K{3-1}",                                       // backwards
		"MEGACO/2 mg T=1/2{C=1{MF=a}}",                             // segments only on replies
		"MEGACO/2 mg T=1{C=1{MF=a{x=\"never ends}}}",               //
		"MEGACO/2 mg T=1{C=1{MF=a{x=[1:2:3]}}}",                    // range of three
		"MEGACO/2 mg T=1{C=1{MF=a}} trailing",                      //
		"MEGACO/2 mg T=1{C=1{MF=a}}}",                              //
		"MEGACO/2 mg T=1" + strings.Repeat("{x", 40),               // too deep
		"MEGACO/2 mg T=1{C=1{MF=" + strings.Repeat("a", 65) + "}}", // pathNAME is 64 at most
	} {
		if m, err := Parse([]byte(s)); err == nil || !errors.Is(err, ErrSyntax) {
			t.Errorf("%q: %v %+v", s, err, m)
		}
	}
}

func TestEncode(t *testing.T) {
	m := &Message{Version: 2, MID: "[192.0.2.1]:2944", Transactions: []*Transaction{{
		Kind: Request, ID: 5, Actions: []*Action{{Context: Choose, Commands: []*Command{{
			Type: AddToken, Terms: []string{"$"},
			Desc: []*Node{{Name: MediaToken.Long, Body: []*Node{{Name: LocalToken.Long, IsRaw: true, Raw: "v=0\nm=audio $ RTP/AVP 0\n"}}}},
		}}}},
	}}}
	b, err := Encode(m)
	if err != nil {
		t.Fatal(err)
	}
	want := "MEGACO/2 [192.0.2.1]:2944\nTransaction=5{Context=${Add=${Media{Local{\nv=0\nm=audio $ RTP/AVP 0\n}}}}}"
	if string(b) != want {
		t.Fatalf("%s", b)
	}
	for name, bad := range map[string]*Message{
		"version":   {Version: 0, MID: "a", Error: &Error{Code: 1}},
		"mid":       {Version: 2, MID: "a b", Error: &Error{Code: 1}},
		"empty":     {Version: 2, MID: "a"},
		"both":      {Version: 2, MID: "a", Error: &Error{Code: 1}, Transactions: []*Transaction{{Kind: Pending}}},
		"quote":     {Version: 2, MID: "a", Error: &Error{Code: 1, Text: `say "hi"`}},
		"no action": {Version: 2, MID: "a", Transactions: []*Transaction{{Kind: Request}}},
		"no term":   {Version: 2, MID: "a", Transactions: []*Transaction{{Kind: Request, Actions: []*Action{{Commands: []*Command{{Type: AddToken}}}}}}},
		"name":      {Version: 2, MID: "a", Transactions: []*Transaction{{Kind: Request, Actions: []*Action{{Props: []*Node{{Name: "a b"}}}}}}},
		"after seg": {Version: 2, MID: "a", Transactions: []*Transaction{{Kind: SegmentReply}, {Kind: Pending}}},
	} {
		if _, err := Encode(bad); !errors.Is(err, ErrEncode) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func FuzzParse(f *testing.F) {
	f.Add([]byte(register))
	f.Add([]byte(call))
	f.Add([]byte(`!/2 mg1 T=5{C=1{N=a{OE=7{20261221T10101010:al/of{init=False},g/sc{ x # 3, y > "q r" }}}}}`))
	f.Add([]byte(`!/2 mg1 T=4{C=1{TP{a,b,OW,ST=1},PR=3,EG,MF=[a,b]{DM=dp{(0|xx.)},E=1{dd/ce{DM={[1-3]x}}}}}}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		m, err := Parse(b)
		if err != nil {
			return
		}
		// What we read, we can write, and it reads back the same.
		e, err := Encode(m)
		if err != nil {
			return // e.g. a value with characters the encoder will not quote
		}
		m2, err := Parse(e)
		if err != nil {
			t.Fatalf("%q\nencoded %q: %v", b, e, err)
		}
		if !reflect.DeepEqual(m, m2) {
			t.Fatalf("%q\nencoded %q\nreads differently", b, e)
		}
	})
}
