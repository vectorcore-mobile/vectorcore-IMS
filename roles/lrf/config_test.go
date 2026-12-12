package lrf

import (
	"os"
	"testing"

	"vectorcore-ims/internal/config"
)

// The example, and the lab config when LABCFG names it, load; every
// restart path names a setting.
func TestLoadExample(t *testing.T) {
	if err := config.CheckPaths(&Config{}, RestartPaths); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"../../config/lrf.example.yaml", os.Getenv("LABCFG")} {
		if p == "" {
			continue
		}
		var c Config
		if err := config.Load(p, &c); err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		if p != os.Getenv("LABCFG") {
			s, _ := c.Settings()
			if !s.Locate || s.AddWhenPresent || s.GMLC.Timeout.Seconds() != 5 || len(s.Routes["urn:service:sos"]) != 1 {
				t.Errorf("%+v", s)
			}
		}
	}
}

func TestSettingsValidate(t *testing.T) {
	var c Config
	if err := config.Load("../../config/lrf.example.yaml", &c); err != nil {
		t.Fatal(err)
	}
	good, _ := c.Settings()
	for name, change := range map[string]func(*Settings){
		"no sos":        func(s *Settings) { s.Routes = map[string][]string{"urn:service:sos.fire": {"sip:p;lr"}} },
		"no lr":         func(s *Settings) { s.Routes = map[string][]string{urnSOS: {"sip:p"}} },
		"headers":       func(s *Settings) { s.Routes = map[string][]string{urnSOS: {"sip:p;lr?x=y"}} },
		"not sos":       func(s *Settings) { s.Routes[urnSOS+"x"] = []string{"sip:p;lr"} },
		"too many":      func(s *Settings) { s.Routes = map[string][]string{urnSOS: make([]string, 11)} },
		"gmlc url":      func(s *Settings) { s.GMLC.URL = "ftp://x" },
		"gmlc password": func(s *Settings) { s.GMLC.Password = "" },
		"gmlc timeout":  func(s *Settings) { s.GMLC.Timeout = 500e6 },
		"ioi":           func(s *Settings) { s.IOI = "a b" },
	} {
		s := good
		s.Routes = map[string][]string{urnSOS: good.Routes[urnSOS]}
		change(&s)
		if s.Validate() == nil {
			t.Errorf("%s accepted", name)
		}
	}
	// Without location, the gmlc section may be left out.
	s := good
	s.Locate, s.GMLC = false, GMLC{}
	if err := s.Validate(); err != nil {
		t.Error(err)
	}
}
