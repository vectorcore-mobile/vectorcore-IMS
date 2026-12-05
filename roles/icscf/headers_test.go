package icscf

import (
	"strings"
	"testing"

	"vectorcore-ims/internal/sip"
)

// TS 23.003 §13.4 — canonical forms on Cx.
func TestCanonical(t *testing.T) {
	for in, want := range map[string]string{
		"sip:alice@ims.example.net:5060;transport=tcp?x=y": "sip:alice@ims.example.net",
		"sip:ims.example.net":                              "sip:ims.example.net",
		"tel:+1-555-000-1111;npdi":                         "tel:+15550001111",
		"tel:+1(555)000.1111":                              "tel:+15550001111",
		"tel:5550001111;phone-context=example.net":         "",
		"tel:+":      "",
		"mailto:a@b": "",
	} {
		u, err := sip.ParseURI(in)
		if err != nil {
			t.Fatal(in, err)
		}
		if got := canonical(u); got != want {
			t.Errorf("%s: %q", in, got)
		}
	}
}

// TS 24.229 §5.3.2.1 step 1b.
func TestTelFromSIP(t *testing.T) {
	for in, want := range map[string]string{
		"sip:+15550001111;npdi@ims.example.net;user=phone": "tel:+15550001111;npdi",
		"sip:+15550001111@ims.example.net;user=PHONE":      "tel:+15550001111",
		"sip:+15550001111@ims.example.net":                 "",
		"sip:15550001111@ims.example.net;user=phone":       "",
		"sip:+15550001111@ims.example.net;user=phone;gr":   "",
		"tel:+15550001111":                                 "",
	} {
		u, _ := sip.ParseURI(in)
		tel, ok := telFromSIP(u)
		if got := tel.String(); ok && got != want || !ok && want != "" {
			t.Errorf("%s: %q %v", in, got, ok)
		}
	}
}

func TestPrivateFromTo(t *testing.T) {
	for in, want := range map[string]string{
		`"A" <sip:alice@ims.example.net:5060;user=phone>;tag=x`: "alice@ims.example.net",
		"sip:alice@ims.example.net":                             "alice@ims.example.net",
		"<tel:+15550001111;npdi>":                               "+15550001111",
		"<bad":                                                  "",
	} {
		if got := privateFromTo(in); got != want {
			t.Errorf("%s: %q", in, got)
		}
	}
}

func TestVisitedNetwork(t *testing.T) {
	for in, want := range map[string]string{
		`"ims.example.net"`:                     "ims.example.net",
		`"a \"b\"";x=y, other`:                  `a "b"`,
		`ims.example.net;x=y`:                   "ims.example.net",
		` visited.example.net , second.example`: "visited.example.net",
		`"open`:                                 "",
	} {
		m := &sip.Message{Headers: []sip.Header{{Name: "P-Visited-Network-ID", Value: in}}}
		if got := visitedNetwork(m); got != want {
			t.Errorf("%s: %q", in, got)
		}
	}
	if visitedNetwork(&sip.Message{}) != "" {
		t.Error("absent")
	}
}

func TestHasICID(t *testing.T) {
	if !hasICID("icid-value=1;orig-ioi=x") || !hasICID("orig-ioi=x; ICID-VALUE = 2") || hasICID("orig-ioi=x") || hasICID("") {
		t.Error("hasICID")
	}
}

func TestWithFlag(t *testing.T) {
	u, _ := sip.ParseURI("sip:s.example.net:6060;transport=tcp")
	if got := withFlag(withFlag(u, "lr"), "lr").String(); got != "sip:s.example.net:6060;transport=tcp;lr" {
		t.Error(got)
	}
	if u.String() != "sip:s.example.net:6060;transport=tcp" {
		t.Error("original changed")
	}
	tel, _ := sip.ParseURI("tel:+1")
	if withFlag(tel, "lr").String() != "tel:+1" {
		t.Error("tel changed")
	}
}

// FuzzHeaders runs the header readers on any value.
func FuzzHeaders(f *testing.F) {
	for _, s := range []string{`"ims.example.net";x`, `<sip:+1@h;user=phone>;tag=1`, `*`, `<sip:a@b>;expires=0, *`,
		"tel:+1-2;npdi", "sip:+1;a@h;user=phone;gr", `"a\`} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		m := &sip.Message{Headers: []sip.Header{{Name: "P-Visited-Network-ID", Value: s}, {Name: "Contact", Value: s},
			{Name: "Expires", Value: s}}}
		_ = visitedNetwork(m)
		_ = deRegistration(m)
		_ = privateFromTo(s)
		_ = hasICID(s)
		if u, err := sip.ParseURI(s); err == nil {
			_ = canonical(u)
			if tel, ok := telFromSIP(u); ok && !strings.HasPrefix(tel.String(), "tel:+") {
				t.Errorf("%q -> %q", s, tel.String())
			}
		}
	})
}
