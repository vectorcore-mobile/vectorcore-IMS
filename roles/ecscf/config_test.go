package ecscf

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"vectorcore-ims/internal/config"
)

// The example, and the lab config when LABCFG names it, load.
func TestLoadExample(t *testing.T) {
	for _, p := range []string{"../../config/ecscf.example.yaml", os.Getenv("LABCFG")} {
		if p == "" {
			continue
		}
		var c Config
		if err := config.Load(p, &c); err != nil {
			t.Errorf("%s: %v", p, err)
		}
	}
}

func TestExampleConfig(t *testing.T) {
	b, err := os.ReadFile("../../config/ecscf.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	load := func(s string) (*Config, error) {
		p := filepath.Join(t.TempDir(), "c.yaml")
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		var c Config
		return &c, config.Load(p, &c)
	}
	s := string(b)
	c, err := load(s)
	if err != nil {
		t.Fatalf("example config: %v", err)
	}
	set, _ := c.Settings()
	sos := set.Routes["urn:service:sos"]
	if len(sos) != 2 || sos[1].Tel != "tel:+15550100911" || set.Routes["urn:service:sos.police"][0].IBCF == "" ||
		set.Numbers["911"] != "urn:service:sos" || set.AnswerNumber != "911" || set.CPC || set.OLI != "" ||
		set.PSAPTimeout.Seconds() != 5 || set.ForgetAfter.Hours() != 12 || set.AdminRelease || len(set.Trusted) != 3 ||
		set.MaxRedirects != 2 || set.Heartbeat.Seconds() != 30 || set.AdditionalData.Enabled {
		t.Errorf("%+v", set)
	}
	// Additional data on: the example's values are good.
	on := strings.Replace(s, "additional_data:\n  enabled: false", "additional_data:\n  enabled: true", 1)
	c, err = load(on)
	if err != nil {
		t.Fatalf("additional data on: %v", err)
	}
	set, _ = c.Settings()
	if a := set.AdditionalData; !a.Enabled || a.URL != "https://ecscf.ims.example.net:8443" || a.Keep.Hours() != 2 ||
		a.ServiceType != "wireless" || len(a.Languages) != 1 {
		t.Errorf("%+v", a)
	}
	plain := strings.Replace(s, `{psap: "sip:sos.psap.example.net;lr"}`, `{psap: "sip:sos.psap.example.net;lr", plain_urn: true}`, 1)
	if c, err = load(plain); err != nil {
		t.Fatalf("plain_urn: %v", err)
	} else if set, _ = c.Settings(); !set.Routes["urn:service:sos"][0].PlainURN {
		t.Error("plain_urn not read")
	}
	for name, bad := range map[string]string{
		"empty":          "",
		"no host":        strings.Replace(s, "host: ecscf.ims.example.net", `host: ""`, 1),
		"no trusted":     strings.Replace(s, `trusted: ["192.0.2.10", "192.0.2.80/31", "198.51.100.0/24"]`, "trusted: []", 1),
		"no ioi":         strings.Replace(s, "ioi: ims.example.net", `ioi: ""`, 1),
		"bad number":     strings.Replace(s, `"911": urn:service:sos`, `"9x1": urn:service:sos`, 1),
		"number URN":     strings.Replace(s, `"112": urn:service:sos`, `"112": urn:service:counseling`, 1),
		"answer number":  strings.Replace(s, `answer_number: "911"`, `answer_number: "tel:911"`, 1),
		"no cpc":         strings.Replace(s, "  cpc: false\n", "", 1),
		"no oli":         strings.Replace(s, "  oli: \"\"\n", "", 1),
		"bad oli":        strings.Replace(s, `oli: ""`, `oli: "6"`, 1),
		"psap timeout":   strings.Replace(s, "psap_timeout: 5s", "psap_timeout: 32s", 1),
		"no sos route":   strings.Replace(s, "- urn: urn:service:sos\n", "- urn: urn:service:sos.ambulance\n", 1),
		"route URN":      strings.Replace(s, "urn: urn:service:sos.police", "urn: urn:service:police", 1),
		"twice":          strings.Replace(s, "urn: urn:service:sos.police", "urn: urn:service:sos", 1),
		"psap no lr":     strings.Replace(s, `"sip:sos.psap.example.net;lr"`, `"sip:sos.psap.example.net"`, 1),
		"psap tel":       strings.Replace(s, `{psap: "sip:sos.psap.example.net;lr"}`, `{psap: "sip:sos.psap.example.net;lr", tel: "tel:911"}`, 1),
		"tel not tel":    strings.Replace(s, `tel: "tel:+15550100911"`, `tel: "sip:911@x"`, 1),
		"tel no bgcf":    strings.Replace(s, `, bgcf: "sip:bgcf.ims.example.net;lr"`, "", 1),
		"empty target":   strings.Replace(s, `{psap: "sip:sos.psap.example.net;lr"}`, "{}", 1),
		"no forget":      strings.Replace(s, "forget_after: 12h", "forget_after: 0s", 1),
		"no release":     strings.Replace(s, "  admin_release: false", "", 1),
		"dns server":     strings.Replace(s, "dns_server: 192.0.2.53:53", "dns_server: dns", 1),
		"timer c":        strings.Replace(s, "timer_c: 181s", "timer_c: 180s", 1),
		"api":            strings.Replace(s, "listen: 127.0.0.1:8083", "listen: x", 1),
		"shutdown":       strings.Replace(s, "shutdown_timeout: 5s", "shutdown_timeout: 0s", 1),
		"unknown field":  s + "extra: 1\n",
		"no targets":     strings.Replace(s, "    - urn: urn:service:sos.police\n      targets:\n        - {psap: \"sip:police.psap.example.net;lr\", ibcf: \"sip:ibcf.ims.example.net;lr\"}\n", "    - urn: urn:service:sos.police\n      targets: []\n", 1),
		"ibcf with tel":  strings.Replace(s, `{tel: "tel:+15550100911", bgcf: "sip:bgcf.ims.example.net;lr"}`, `{tel: "tel:+15550100911", bgcf: "sip:bgcf.ims.example.net;lr", ibcf: "sip:i;lr"}`, 1),
		"no redirects":   strings.Replace(s, "  max_redirects: 2\n", "", 1),
		"redirects":      strings.Replace(s, "max_redirects: 2", "max_redirects: 11", 1),
		"no heartbeat":   strings.Replace(s, "  heartbeat: 30s\n", "", 1),
		"heartbeat":      strings.Replace(s, "heartbeat: 30s", "heartbeat: -1s", 1),
		"plain with tel": strings.Replace(s, `bgcf: "sip:bgcf.ims.example.net;lr"}`, `bgcf: "sip:bgcf.ims.example.net;lr", plain_urn: true}`, 1),
		"no add. data":   strings.Replace(s, "  enabled: false\n", "", 1),
		"data http":      strings.Replace(on, "url: https://", "url: http://", 1),
		"data path":      strings.Replace(on, "example.net:8443 ", "example.net:8443/x", 1),
		"data listen":    strings.Replace(on, "listen: 127.0.0.1:8443", "listen: x", 1),
		"data cert":      strings.Replace(on, "cert_file: /etc/vectorcore/ecscf.crt", `cert_file: ""`, 1),
		"data keep":      strings.Replace(on, "keep: 2h", "keep: 0s", 1),
		"data name":      strings.Replace(on, "provider_name: Example Mobile", `provider_name: ""`, 1),
		"data id":        strings.Replace(on, "provider_id: ims.example.net", `provider_id: ""`, 1),
		"data series":    strings.Replace(on, "provider_id_series: domain", "provider_id_series: FCC", 1),
		"data nena":      strings.Replace(on, "provider_id_series: domain", "provider_id_series: NENA", 1),
		"data contact":   strings.Replace(on, "contact_uri: tel:+15550100100", "contact_uri: mailto:x@y", 1),
		"data language":  strings.Replace(on, "languages: [en]", "languages: []", 1),
		"data type":      strings.Replace(on, "service_type: wireless", "service_type: cellular", 1),
		"data mobility":  strings.Replace(on, "service_mobility: Mobile", "service_mobility: Moving", 1),
		"data env":       strings.Replace(on, "service_type: wireless", "service_type: POTS", 1),
		"data env value": strings.Replace(on, `service_environment: ""`, "service_environment: Home", 1),
		"bgcf with psap": strings.Replace(s, `{psap: "sip:sos.psap.example.net;lr"}`, `{psap: "sip:sos.psap.example.net;lr", bgcf: "sip:b;lr"}`, 1),
	} {
		if bad == s {
			t.Fatalf("%s: replacement did not apply", name)
		}
		if _, err := load(bad); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
