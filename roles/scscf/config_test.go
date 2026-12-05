package scscf

import (
	"os"
	"testing"

	"vectorcore-ims/internal/config"
)

func TestLoadExample(t *testing.T) {
	for _, p := range []string{"../../config/scscf.example.yaml", os.Getenv("LABCFG")} {
		if p == "" {
			continue
		}
		var c Config
		if err := config.Load(p, &c); err != nil {
			t.Errorf("%s: %v", p, err)
		}
	}
}
