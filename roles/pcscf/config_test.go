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
	for name, bad := range map[string]string{
		"empty":         "",
		"unknown field": s + "\nextra: 1\n",
		"public API":    strings.Replace(s, "127.0.0.1:8080", "0.0.0.0:8080", 1),
		"bad duration":  strings.Replace(s, "shutdown_timeout: 5s", "shutdown_timeout: 5", 1),
	} {
		if load(bad) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
