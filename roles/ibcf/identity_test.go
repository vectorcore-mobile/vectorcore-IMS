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

func TestIdentitySettingsRefused(t *testing.T) {
	for setting, on := range map[string]func(*Peer){
		"accept_identity":  func(p *Peer) { p.AcceptIdentity = true },
		"from_as_identity": func(p *Peer) { p.FromAsIdentity = true },
	} {
		for name, change := range map[string]func(*Peer){
			"alone":     nil,
			"trusted":   func(p *Peer) { p.Trusted = true },
			"subscribe": func(p *Peer) { p.Subscribe = true },
		} {
			s := settings()
			on(&s.Peers[0])
			if change == nil {
				if err := s.Validate(); err != nil {
					t.Errorf("%s alone: %v", setting, err)
				}
				continue
			}
			change(&s.Peers[0])
			if err := s.Validate(); err == nil || !strings.Contains(err.Error(), setting) {
				t.Errorf("%s with %s: %v", setting, name, err)
			}
		}
	}
}

// from_as_identity through the IBCF: a call from the peer, alone and with
// accept_identity, and nothing in the answer to a call to it.
func TestFromAsIdentity(t *testing.T) {
	const from = `"Jane Doe" <sip:15557654321@10.0.0.20;user=phone>`
	const copied = `"Jane Doe" <sip:+15557654321@10.0.0.20;user=phone>`
	for _, c := range []struct {
		name           string
		copy, accept   bool
		asserted, want string
	}{
		{"off", false, false, "", ""},
		{"on", true, false, "", copied},
		{"on, asserted one not accepted", true, false, labPhone, copied},
		{"both, asserted one present", true, true, labPhone, labPhone},
		{"both, only From", true, true, "", copied},
	} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				set := settings()
				set.Peers[0].FromAsIdentity, set.Peers[0].AcceptIdentity, set.Peers[0].AddPlus = c.copy, c.accept, 11
				r := newRig(t, set)
				defer r.e.Close()
				extra := "Privacy: id\n"
				if c.asserted != "" {
					extra += "P-Asserted-Identity: " + c.asserted + "\n"
				}
				msg := request("INVITE", "sip:+15550001@10.0.0.2", "10.0.0.20:5060", extra, sdpOut)
				send(r.carrier, outAddr, strings.Replace(msg, "From: <sip:+15550001@ims.example>", "From: "+from, 1))
				inv := r.icscf1.expect("INVITE")
				if ids, _ := inv.List("P-Asserted-Identity"); strings.Join(ids, ", ") != c.want {
					t.Errorf("P-Asserted-Identity %q, want %q", ids, c.want)
				}
				if inv.Get("Privacy") != "id" || !strings.HasPrefix(inv.Get("From"), from+";tag=") {
					t.Errorf("Privacy %q, From %s", inv.Get("Privacy"), inv.Get("From"))
				}
			})
		})
	}
	synctest.Test(t, func(t *testing.T) {
		set := settings()
		set.Peers[0].FromAsIdentity = true
		r := newRig(t, set)
		defer r.e.Close()
		send(r.bgcf, inAddr, request("INVITE", "tel:+15551234", "10.0.0.30:5060",
			"Route: <sip:ibcf.ims.example;lr>, <sip:10.0.0.20:5060;transport=tcp;lr>\nPrivacy: id\n"+insideHeaders, sdpIn))
		inv := r.carrier.expect("INVITE")
		leaks(t, inv, "P-Asserted-Identity") // toward the peer: "id" is carried out
		r.carrier.reply(outAddr, inv, 200, "", sdpOut)
		leaks(t, r.bgcf.expect("200 INVITE"), "P-Asserted-Identity")
	})
}

// Which From is copied, and into which messages.
func TestFromAsIdentityCases(t *testing.T) {
	for _, c := range []struct{ from, want string }{
		{`"Jane" <sip:+1-555-765-4321@h:5070>;tag=1`, `"Jane" <sip:+15557654321@h:5070>`},
		{`sip:+15557654321@h;tag=1`, `<sip:+15557654321@h>`},
		{`<tel:+15557654321>;tag=1`, `<tel:+15557654321>`},
		{`<sip:+15557654321;x=y:pw@h>;tag=1`, `<sip:+15557654321@h>`},
		{`<sip:15557654321@h>;tag=1`, `<sip:+15557654321@h>`}, // add_plus_digits
		{`<sip:5557654321@h>;tag=1`, ""},                      // 10 digits: not a global number
		{`"Jane" <sip:1001@h>;tag=1`, ""},
		{`"Jane" <sip:jane@h>;tag=1`, ""},
		{`<sip:h>;tag=1`, ""},
		{`<tel:15557654321;phone-context=+1>;tag=1`, ""},
		{`"Anonymous" <sip:anonymous@anonymous.invalid>;tag=1`, ""}, // TS 23.003 §13.6
		{`<sip:unavailable@unknown.invalid>;tag=1`, ""},             // §13.7
		{`Anonymous <sip:+15557654321@h>;tag=1`, ""},
	} {
		m := &sip.Message{Method: "INVITE", RequestURI: "tel:+15550001"}
		m.Add("From", c.from)
		m.Add("To", "<tel:+15550001>")
		inDialog, ack, response := m.Clone(), m.Clone(), m.Clone()
		inDialog.Set("To", "<tel:+15550001>;tag=2")
		ack.Method = "ACK"
		response.Method, response.RequestURI, response.StatusCode = "", "", 200
		for _, x := range []*sip.Message{inDialog, ack, response} {
			if fromAsIdentity(x, 11); x.Count("P-Asserted-Identity") != 0 {
				t.Errorf("%s: copied into %s", c.from, x.Bytes())
			}
		}
		if fromAsIdentity(m, 11); m.Get("P-Asserted-Identity") != c.want {
			t.Errorf("%s: %q, want %q", c.from, m.Get("P-Asserted-Identity"), c.want)
		}
	}
}

// The settings are read from the file, and off when left out.
func TestIdentityConfig(t *testing.T) {
	b, err := os.ReadFile("../../config/ibcf.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for name, get := range map[string]func(Peer) bool{
		"accept_identity":  func(p Peer) bool { return p.AcceptIdentity },
		"from_as_identity": func(p Peer) bool { return p.FromAsIdentity },
	} {
		line := "    " + name + ": false\n"
		if strings.Count(string(b), line) != 1 {
			t.Fatalf("the example has no %s line", name)
		}
		for with, want := range map[string]bool{"": false, line: false, "    " + name + ": true\n": true} {
			p := filepath.Join(t.TempDir(), "ibcf.yaml")
			if err := os.WriteFile(p, []byte(strings.Replace(string(b), line, with, 1)), 0o600); err != nil {
				t.Fatal(err)
			}
			var c Config
			if err := config.Load(p, &c); err != nil {
				t.Fatal(err)
			}
			if s, err := c.Settings(); err != nil || get(s.Peers[0]) != want {
				t.Errorf("%q: %v, %v", with, s.Peers[0], err)
			}
		}
	}
}
