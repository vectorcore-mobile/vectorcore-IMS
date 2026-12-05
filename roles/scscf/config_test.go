package scscf

import (
	"os"
	"strings"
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

// The isc switches have no default: each must be set.
func TestISCSwitchesRequired(t *testing.T) {
	for _, field := range []string{"record_route", "served_user_params"} {
		var c Config
		if err := config.Load("../../config/scscf.example.yaml", &c); err != nil {
			t.Fatal(err)
		}
		if field == "record_route" {
			c.ISC.RecordRoute = nil
		} else {
			c.ISC.ServedUserParams = nil
		}
		if _, err := c.Settings(); err == nil || !strings.Contains(err.Error(), "isc."+field) {
			t.Errorf("%s missing: %v", field, err)
		}
	}
}
