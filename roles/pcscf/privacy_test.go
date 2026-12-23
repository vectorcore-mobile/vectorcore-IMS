package pcscf

import (
	"testing"
	"testing/synctest"

	"vectorcore-ims/internal/sip"
)

const (
	shownSIP = `"Alice" <sip:+15550001111@` + home + `>`
	shownTel = `"Alice" <tel:+15550001111>`
)

// privacyCases: which Privacy values keep P-Asserted-Identity from a phone.
var privacyCases = []struct {
	name    string
	privacy []string
	hidden  bool
}{
	{"no Privacy", nil, false},
	{"none", []string{"none"}, false},       // RFC 3325 §7
	{"user alone", []string{"user"}, false}, // TS 24.607 §4.5.2.9
	{"id", []string{"id"}, true},            // RFC 3325 §7
	{"header", []string{"header"}, true},    // TS 24.607 §4.5.2.9
	{"several", []string{"critical; ID"}, true},
	{"two lines", []string{"user", "id"}, true},
}

// checkIdentity checks a message the phone was sent: both identities or none,
// and Privacy as it came (TS 24.229 §4.4.2).
func checkIdentity(t *testing.T, m *sip.Message, privacy []string, hidden bool) {
	t.Helper()
	want := 2
	if hidden {
		want = 0
	}
	if ids, _ := m.List("P-Asserted-Identity"); len(ids) != want || want == 2 && (ids[0] != shownSIP || ids[1] != shownTel) {
		t.Errorf("%s: P-Asserted-Identity %q, want %d", m.Method, ids, want)
	}
	var got []string
	for _, h := range m.Headers {
		if h.Name == "Privacy" {
			got = append(got, h.Value)
		}
	}
	if len(got) != len(privacy) {
		t.Fatalf("Privacy %q, want %q", got, privacy)
	}
	for i := range got {
		if got[i] != privacy[i] {
			t.Errorf("Privacy %q, want %q", got, privacy)
		}
	}
}

func identify(m *sip.Message, privacy []string) {
	m.Del("P-Asserted-Identity")
	m.Del("Privacy")
	m.Add("P-Asserted-Identity", shownSIP)
	m.Add("P-Asserted-Identity", shownTel)
	for _, v := range privacy {
		m.Add("Privacy", v)
	}
}

// TS 24.229 §4.4.2, TS 23.228 §5.11.4.2 step 8 — a caller who withholds their
// identity: neither number nor name reaches the called phone.
// pcap: testdata/pcaps/volte-iphone-nokia-calls.pcap frame 28
func TestWithheldCaller(t *testing.T) {
	for _, c := range privacyCases {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := newRig(t, nil)
				r.register()
				msgs, _, _ := load(t, "volte-iphone-nokia-calls.pcap")
				inv := msgs[27].Clone()
				inv.Set("Route", r.path())
				identify(inv, c.privacy)
				checkIdentity(t, r.to(r.in(sAddr, "udp", inv), phone), c.privacy, c.hidden)
			})
		})
	}
}

// The same for the answer: a called user who withholds their identity.
func TestWithheldCalled(t *testing.T) {
	for _, c := range privacyCases {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := newRig(t, nil)
				r.register()
				msgs, _, _ := load(t, "volte-iphone-mo-remote-bye.pcap")
				inv := r.to(r.in(phone, "tcp", msgs[19]), sAddr)
				ok := answer(inv, 200, "Contact", "<sip:198.18.25.105:5060>")
				identify(ok, c.privacy)
				checkIdentity(t, r.to(r.in(sAddr, "tcp", ok), phone), c.privacy, c.hidden)
			})
		})
	}
}

// A request inside a call, such as an UPDATE from the far side.
func TestWithheldInCall(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := receivedCall(t)
		m := c.send(false, "INFO", 200, "P-Asserted-Identity", shownSIP, "Privacy", "id")
		if m == nil {
			t.Fatal("INFO not passed on")
		}
		checkIdentity(t, m, []string{"id"}, true)
	})
}

// TS 24.229 §5.2.6.3.3 6) — a display name given at registration goes with the
// identity in P-Asserted-Identity; one the phone sends does not.
func TestRegisteredName(t *testing.T) {
	alice, _ := sip.ParseNameAddr(shownSIP)
	p := &PCSCF{}
	for _, preferred := range []string{"", `"Mallory" <` + alice.URI + `>`} {
		m := &sip.Message{Method: "INVITE", RequestURI: "sip:b@x"}
		if preferred != "" {
			m.Add("P-Preferred-Identity", preferred)
		}
		p.assert(m, []sip.NameAddr{alice})
		if got := m.Get("P-Asserted-Identity"); got != shownSIP {
			t.Errorf("preferred %q: P-Asserted-Identity %s", preferred, got)
		}
	}
}
