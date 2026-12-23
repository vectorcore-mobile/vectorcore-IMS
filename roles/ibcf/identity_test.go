package ibcf

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/synctest"

	"vectorcore-ims/internal/config"
	"vectorcore-ims/internal/sip"
)

// accepting are the settings with accept_identity on for the carrier.
func accepting() Settings {
	s := settings()
	s.Peers[0].AcceptIdentity = true
	return s
}

const labPhone = `"Lab Phone" <sip:+15551234@carrier.example>`

// TS 24.229 §5.10.6.2 — accept_identity keeps P-Asserted-Identity from the
// peer, in requests and responses; the rest of the screening does not change.
func TestAcceptIdentity(t *testing.T) {
	const others = "P-Charging-Vector: icid-value=x\nP-Access-Network-Info: IEEE-802.11\nFeature-Caps: *;+a\n" +
		"P-Served-User: <sip:+15550001@ims.example>\nP-Preferred-Identity: <sip:x@y>\nResource-Priority: esnet.0\n"
	gone := []string{"P-Charging-Vector", "P-Access-Network-Info", "Feature-Caps", "P-Served-User", "P-Preferred-Identity", "Resource-Priority"}
	for _, on := range []bool{false, true} {
		set, want := settings(), ""
		if on {
			set, want = accepting(), labPhone
		}
		synctest.Test(t, func(t *testing.T) {
			r := newRig(t, set)
			defer r.e.Close()
			send(r.carrier, outAddr, request("INVITE", "sip:+15550001@10.0.0.2", "10.0.0.20:5060",
				"P-Asserted-Identity: "+labPhone+"\nPrivacy: id\n"+others, sdpOut))
			inv := r.icscf1.expect("INVITE")
			leaks(t, inv, gone...)
			if got := inv.Get("P-Asserted-Identity"); got != want {
				t.Errorf("on %v: request: P-Asserted-Identity %q, want %q", on, got, want)
			}
			if inv.Get("Privacy") != "id" { // §4.4.2
				t.Errorf("Privacy %q", inv.Get("Privacy"))
			}
		})
		synctest.Test(t, func(t *testing.T) {
			r := newRig(t, set)
			defer r.e.Close()
			send(r.bgcf, inAddr, request("INVITE", "tel:+15551234", "10.0.0.30:5060",
				"Route: <sip:ibcf.ims.example;lr>, <sip:10.0.0.20:5060;transport=tcp;lr>\nPrivacy: id\n"+insideHeaders, sdpIn))
			inv := r.carrier.expect("INVITE")
			// Toward the peer nothing changes: "id" is carried out (§5.10.8).
			leaks(t, inv, "P-Asserted-Identity", "P-Charging", "P-Access-Network-Info", "Feature-Caps")
			r.carrier.reply(outAddr, inv, 200, "P-Asserted-Identity: "+labPhone+"\n"+strings.TrimSuffix(others, "\n"), sdpOut)
			ok := r.bgcf.expect("200 INVITE")
			leaks(t, ok, gone...)
			if got := ok.Get("P-Asserted-Identity"); got != want {
				t.Errorf("on %v: response: P-Asserted-Identity %q, want %q", on, got, want)
			}
		})
	}
}

// RFC 3325 §9.1 — one value, or a SIP and a tel URI.
func TestOneIdentity(t *testing.T) {
	const tel = `"Lab Phone" <tel:+15551234>`
	for _, c := range []struct {
		name     string
		in, want []string
	}{
		{"none", nil, nil},
		{"both", []string{labPhone, tel}, []string{labPhone, tel}},
		{"both on one line", []string{tel + ", " + labPhone}, []string{tel, labPhone}},
		{"too many", []string{labPhone, "<sips:b@x>", tel, "<tel:+1999>", "<sip:c@x>"}, []string{labPhone, tel}},
		{"other scheme", []string{"<mailto:a@x>"}, nil},
		{"one not readable", []string{"<sip:a", labPhone}, nil},
		// §4.4.12, §4.4.15
		{"parameters", []string{"<tel:+15551234;cpc=operator;oli=1>"}, []string{"<tel:+15551234>"}},
	} {
		m := &sip.Message{Method: "INVITE", RequestURI: "tel:+15550001"}
		for _, v := range c.in {
			m.Add("P-Asserted-Identity", v)
		}
		screenIn(m, true)
		if got, err := m.List("P-Asserted-Identity"); err != nil || !slices.Equal(got, c.want) {
			t.Errorf("%s: %q (%v), want %q", c.name, got, err, c.want)
		}
	}
}

func TestAcceptIdentityRefused(t *testing.T) {
	if s := accepting(); s.Validate() != nil {
		t.Error(s.Validate())
	}
	for name, change := range map[string]func(*Peer){
		"trusted":   func(p *Peer) { p.Trusted = true },
		"subscribe": func(p *Peer) { p.Subscribe = true },
	} {
		s := accepting()
		change(&s.Peers[0])
		if err := s.Validate(); err == nil || !strings.Contains(err.Error(), "accept_identity") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// The setting is read from the file, and off when left out.
func TestAcceptIdentityConfig(t *testing.T) {
	b, err := os.ReadFile("../../config/ibcf.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	const line = "    accept_identity: false\n"
	if strings.Count(string(b), line) != 1 {
		t.Fatal("the example has no accept_identity line")
	}
	for with, want := range map[string]bool{"": false, line: false, "    accept_identity: true\n": true} {
		p := filepath.Join(t.TempDir(), "ibcf.yaml")
		if err := os.WriteFile(p, []byte(strings.Replace(string(b), line, with, 1)), 0o600); err != nil {
			t.Fatal(err)
		}
		var c Config
		if err := config.Load(p, &c); err != nil {
			t.Fatal(err)
		}
		if s, err := c.Settings(); err != nil || s.Peers[0].AcceptIdentity != want {
			t.Errorf("%q: %v, %v", with, s.Peers[0].AcceptIdentity, err)
		}
	}
}
