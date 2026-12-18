package scscf

import (
	"os"
	"strings"
	"testing"
	"time"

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

// registration.scscf_restoration and restored_expires may be left out.
func TestRestorationDefaults(t *testing.T) {
	no := false
	for _, c := range []struct {
		name string
		set  func(*Config)
		on   bool
	}{
		{"left out", func(*Config) {}, true},
		{"no reregistration SAR", func(c *Config) { c.Registration.ReregistrationSAR = &no }, false},
		{"off", func(c *Config) { c.Registration.SCSCFRestoration = &no }, false},
	} {
		var cfg Config
		if err := config.Load("../../config/scscf.example.yaml", &cfg); err != nil {
			t.Fatal(err)
		}
		cfg.Registration.SCSCFRestoration, cfg.Registration.RestoredExpires = nil, 0
		c.set(&cfg)
		s, err := cfg.Settings()
		if err != nil || s.SCSCFRestoration != c.on || s.RestoredExpires != 10*time.Minute {
			t.Errorf("%s: %v, %v, %v", c.name, s.SCSCFRestoration, s.RestoredExpires, err)
		}
	}
}
