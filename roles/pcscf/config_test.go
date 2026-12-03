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
	off = strings.Replace(off, "enabled: true", "enabled: false", 1) // rx; ipsec is already off
	off = off + s[strings.Index(s, "\napi:"):]
	if err := load(off); err != nil {
		t.Errorf("without Rx: %v", err)
	}
	if err := load(strings.Replace(s, "127.0.0.1:8080", "0.0.0.0:8080", 1)); err != nil {
		t.Errorf("API on every address: %v", err)
	}
	for name, bad := range map[string]string{
		"empty":         "",
		"unknown field": s + "\nextra: 1\n",
		"bad API":       strings.Replace(s, "127.0.0.1:8080", "nowhere", 1),
		"bad duration":  strings.Replace(s, "shutdown_timeout: 5s", "shutdown_timeout: 5", 1),
		"no rx":         strings.Replace(s, "  enabled: true", "", 1),
		"no ipsec":      strings.Replace(s, "ipsec:\n  enabled: false", "", 1),
		"ipsec on":      strings.Replace(s, "ipsec:\n  enabled: false", "ipsec:\n  enabled: true", 1),
		"no policy":     strings.Replace(s, "policy: backup", "policy: x", 1),
		"long wait":     strings.Replace(s, "answer_timeout: 3s", "answer_timeout: 32s", 1),
		"no transport":  strings.Replace(s, "transport: tcp", "transport: udp", 1),
		"no answer":     strings.Replace(s, "no_answer: reject", "no_answer: maybe", 1),
		"no wait":       strings.Replace(s, "  release_wait: 0s", "", 1),
	} {
		if load(bad) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
