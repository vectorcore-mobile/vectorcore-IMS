package pcscf

import (
	"testing"
	"testing/synctest"

	"vectorcore-ims/internal/sip"
)

// pcap: testdata/pcaps/volte-iphone-mo-remote-bye.pcap frames 1-33
func TestCalls(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, _, _ := relayRig(t, rxReject, false)
		if len(r.p.Calls()) != 0 {
			t.Error("subscriptions are shown as calls")
		}
		inv := outgoing(r)
		l := r.p.Calls()
		if len(l) != 1 || !l[0].Outgoing || l[0].Far == "" || l[0].Far != userOf(inv.RequestURI) || !l[0].Answered.IsZero() || l[0].PhoneCodec != "" || !l[0].RTPEngine {
			t.Fatalf("ringing: %+v", l)
		}
		r.in(sAddr, "tcp", okFor(inv))
		l = r.p.Calls()
		if len(l) != 1 || l[0].Answered.IsZero() || l[0].PhoneCodec != "AMR-WB" || l[0].FarCodec != "AMR-WB" || l[0].Transcoded {
			t.Errorf("answered: %+v", l)
		}
		first := l[0].Answered
		r.in(sAddr, "tcp", okFor(inv)) // sent again
		if l = r.p.Calls(); len(l) != 1 || l[0].Answered != first {
			t.Error("answer time changed")
		}
		r.p.Close()
		if len(r.p.Calls()) != 0 {
			t.Error("ended call is shown")
		}
	})
}

func TestCaller(t *testing.T) {
	for _, c := range []struct {
		from, asserted, privacy, want string
		withheld                      bool
	}{
		{"<sip:+1555@a;user=phone>;tag=1", "", "", "+1555", false},
		{"<sip:x@a>;tag=1", "<tel:+1666;phone-context=a>", "", "+1666", false},
		{"<sip:x@a>;tag=1", "<sip:+1777;cpc=x@a>", "none", "+1777", false},
		{"<sip:x@a>;tag=1", "<tel:+1666>", "id", "", true},
		{"<sip:x@a>;tag=1", "", "critical; User", "", true},
	} {
		m := &sip.Message{Method: "INVITE", RequestURI: "sip:a"}
		m.Add("From", c.from)
		if c.asserted != "" {
			m.Add("P-Asserted-Identity", c.asserted)
		}
		if c.privacy != "" {
			m.Add("Privacy", c.privacy)
		}
		if g := caller(m); g.far != c.want || g.withheld != c.withheld {
			t.Errorf("%+v: %+v", c, g)
		}
	}
}
