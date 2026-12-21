package h248

import (
	"strings"
	"testing"
)

func TestCallCommands(t *testing.T) {
	sr, so := SendrecvToken, SendonlyToken
	local := []byte("v=0\r\nc=IN IP4 $\r\nm=audio $ RTP/AVP 8\r\n")
	msg := &Message{Version: 2, MID: "<mgc>", Transactions: []*Transaction{{Kind: Request, ID: 5, Actions: []*Action{
		{Context: Choose, Commands: []*Command{
			AddCommand("tdm/e1_1/1", MediaDescriptor(Stream{Mode: &sr})),
			AddCommand("$", MediaDescriptor(Stream{Mode: &so, Local: local, Remote: []byte("v=0\r\nc=IN IP4 192.0.2.1\r\nm=audio 4000 RTP/AVP 8\r\n")})),
		}},
		{Context: 7, Commands: []*Command{ModifyCommand("tdm/e1_1/1", SignalsDescriptor("cg/rt")), ModifyCommand("tdm/e1_1/1", SignalsDescriptor()),
			SubtractCommand("*")}},
	}}}}
	b, err := Encode(msg)
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for _, want := range []string{"Context=${Add=tdm/e1_1/1{Media{Stream=1{LocalControl{Mode=SendReceive}}}}",
		"Add=${Media{Stream=1{LocalControl{Mode=SendOnly},Local{\nv=0\r\nc=IN IP4 $\r\nm=audio $ RTP/AVP 8\r\n}",
		"Modify=tdm/e1_1/1{Signals{cg/rt}}", "Modify=tdm/e1_1/1{Signals{}}", "W-Subtract=*"} {
		if !strings.Contains(s, want) {
			t.Errorf("no %q in\n%q", want, s)
		}
	}
	back, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if l := back.Transactions[0].Actions[0].Commands[1].Local(); !strings.Contains(string(l), "m=audio $ RTP/AVP 8") {
		t.Errorf("Local %q", l)
	}
	// A reply with the media straight in Media{} (no Stream) is read too.
	r, err := Parse([]byte("!/2 mg P=5{C=7{A=ip/1{M{L{v=0\nc=IN IP4 192.0.2.9\nm=audio 30000 RTP/AVP 8\n}}}}}"))
	if err != nil {
		t.Fatal(err)
	}
	a, err := OneAction(r.Transactions[0])
	if err != nil || a.Context != 7 || !strings.Contains(string(a.Commands[0].Local()), "30000") {
		t.Fatalf("%+v %v", a, err)
	}
	for _, bad := range []string{"!/2 mg P=5{ER=510}", "!/2 mg P=5{C=7{ER=500},C=8{A=a}}", "!/2 mg P=5{C=7{ER=500{\"x\"}}}"} {
		m, err := Parse([]byte(bad))
		if err != nil {
			t.Fatalf("%s: %v", bad, err)
		}
		if _, err := OneAction(m.Transactions[0]); err == nil {
			t.Errorf("%s: no error", bad)
		}
	}
	if (&Command{}).Local() != nil {
		t.Error("Local without media")
	}
}
