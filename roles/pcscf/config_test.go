package pcscf

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"vectorcore-ims/internal/config"
)

func TestExampleConfig(t *testing.T) {
	b, err := os.ReadFile("../../config/pcscf.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	load := func(s string) error {
		p := filepath.Join(t.TempDir(), "c.yaml")
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		return config.Load(p, &Config{})
	}
	s := string(b)
	if err := load(s); err != nil {
		t.Fatalf("example config: %v", err)
	}
	off, _, _ := strings.Cut(s, "diameter:")
	off = strings.ReplaceAll(off, "enabled: true", "enabled: false") + s[strings.Index(s, "\napi:"):]
	if err := load(off); err != nil {
		t.Errorf("without Rx and IPsec: %v", err)
	}
	if err := load(strings.Replace(s, "127.0.0.1:8080", "0.0.0.0:8080", 1)); err != nil {
		t.Errorf("API on every address: %v", err)
	}
	for name, bad := range map[string]string{
		"empty":         "",
		"unknown field": s + "\nextra: 1\n",
		"bad API":       strings.Replace(s, "127.0.0.1:8080", "nowhere", 1),
		"bad duration":  strings.Replace(s, "shutdown_timeout: 5s", "shutdown_timeout: 5", 1),
		"no rx":         strings.Replace(s, "bearer\n  enabled: true", "bearer", 1),
		"no ipsec":      strings.Replace(s, "# needs root or CAP_NET_ADMIN\n  enabled: true", "", 1),
		"MD5":           strings.Replace(s, `suites: ["hmac-sha-1-96/aes-cbc"`, `suites: ["hmac-md5-96/null"`, 1),
		"two ports":     strings.Replace(s, "[5100, 5101, 5102, 5103]", "[5100, 5101]", 1),
		"same port":     strings.Replace(s, "server_port: 6100", "server_port: 5101", 1),
		"main port":     strings.Replace(s, "server_port: 6100", "server_port: 5060", 1),
		"low SPI":       strings.Replace(s, "spi_min: 1000000000", "spi_min: 999999999", 1),
		"short D":       strings.Replace(s, "timer_d: 129s", "timer_d: 1s", 1),
		"no policy":     strings.Replace(s, "policy: backup", "policy: x", 1),
		"long wait":     strings.Replace(s, "answer_timeout: 3s", "answer_timeout: 32s", 1),
		"no transport":  strings.Replace(s, "transport: tcp", "transport: udp", 1),
		"no answer":     strings.Replace(s, "no_answer: reject", "no_answer: maybe", 1),
		"no watch":      strings.Replace(s, "  registration: true", "", 1),
		"no wait":       strings.Replace(s, "  release_wait: 0s", "", 1),
	} {
		if load(bad) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
