package icscf

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"vectorcore-ims/internal/config"
)

func TestExampleConfig(t *testing.T) {
	b, err := os.ReadFile("../../config/icscf.example.yaml")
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
	if len(set.SCSCF) != 2 || set.SCSCF[0].Capabilities[1] != 2 || len(set.Trusted) != 3 || !set.Restoration || set.RegisterTimeout.Seconds() != 5 {
		t.Errorf("%+v", set)
	}
	if cc := c.CxConfig(); cc.DestinationRealm != "epc.example.net" || cc.AnswerTimeout.Seconds() != 5 {
		t.Errorf("%+v", cc)
	}
	if pc := c.Diameter.PeerConfigs(productName, nil); len(pc) != 1 || pc[0].ProductName != "VectorCore I-CSCF" {
		t.Errorf("%+v", pc)
	}
	for name, bad := range map[string]string{
		"empty":          "",
		"log level":      strings.Replace(s, "level: info ", "level: loud ", 1),
		"no host":        strings.Replace(s, "host: icscf.ims.example.net", `host: ""`, 1),
		"bad trusted":    strings.Replace(s, `"192.0.2.10"`, `"pcscf"`, 1),
		"bad range":      strings.Replace(s, `"198.51.100.0/24"`, `"198.51.100.0/33"`, 1),
		"host bits":      strings.Replace(s, `"198.51.100.0/24"`, `"198.51.100.7/24"`, 1),
		"no trusted":     strings.Replace(s, `trusted: ["192.0.2.10", "192.0.2.20/31", "198.51.100.0/24"]`, "trusted: []", 1),
		"tel scscf":      strings.Replace(s, `"sip:scscf2.ims.example.net:6060"`, `"tel:+1"`, 1),
		"no restoration": strings.Replace(s, "  scscf_restoration: true\n", "", 1),
		"no reg timeout": strings.Replace(s, "scscf_register_timeout: 5s", "scscf_register_timeout: 0s", 1),
		"long reg timer": strings.Replace(s, "scscf_register_timeout: 5s", "scscf_register_timeout: 32s", 1),
		"answer timeout": strings.Replace(s, "answer_timeout: 5s", "answer_timeout: 32s", 1),
		"no timeout":     strings.Replace(s, "answer_timeout: 5s", "answer_timeout: 0s", 1),
		"dns server":     strings.Replace(s, "dns_server: 192.0.2.53:53", "dns_server: dns", 1),
		"timer c":        strings.Replace(s, "timer_c: 181s", "timer_c: 180s", 1),
		"no peers realm": strings.Replace(s, "local_realm: ims.example.net", `local_realm: ""`, 1),
		"api":            strings.Replace(s, "listen: 127.0.0.1:8081", "listen: x", 1),
		"shutdown":       strings.Replace(s, "shutdown_timeout: 5s", "shutdown_timeout: 0s", 1),
		"unknown field":  s + "extra: 1\n",
	} {
		if bad == s {
			t.Fatalf("%s: replacement did not apply", name)
		}
		if _, err := load(bad); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
