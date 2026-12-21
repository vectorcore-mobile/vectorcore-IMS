package mgcf

import (
	"log/slog"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"

	"vectorcore-ims/internal/isup"
	"vectorcore-ims/internal/m3ua"
)

func sigtranConfig(t *testing.T) *Config {
	t.Helper()
	b, err := os.ReadFile("../../config/mgcf.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var c Config
	if err := yaml.Unmarshal(b, &c); err != nil {
		t.Fatal(err)
	}
	return &c
}

func TestSIGTRANConfig(t *testing.T) {
	c := sigtranConfig(t)
	if _, _, on, err := c.M3UA(); on || err != nil {
		t.Fatalf("off in the example: %v %v", on, err)
	}
	c.SIGTRAN.Enabled = true
	mc, v, on, err := c.M3UA()
	if !on || err != nil {
		t.Fatal(on, err)
	}
	l := mc.Links[0]
	if v != isup.ITU || mc.PointCode != 9 || mc.NI != 2 || mc.Streams != 16 || len(mc.Destinations) != 1 || mc.Destinations[0] != 10 ||
		mc.Timers.Ack != 2*time.Second || mc.Timers.Beat != 0 ||
		l.Name != "stp1" || l.Port != 2905 || l.Remote[0] != netip.MustParseAddr("192.0.2.20") || *l.RoutingContext != 1 ||
		l.NetworkAppearance != nil || l.TrafficMode != m3ua.Override {
		t.Fatalf("%+v %+v", mc, l)
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}

	for want, f := range map[string]func(*SIGTRANConfig){
		"variant":           func(s *SIGTRANConfig) { s.Variant = "q" },
		"point_code":        func(s *SIGTRANConfig) { s.PointCode = "8-0-0" },
		"network_indicator": func(s *SIGTRANConfig) { s.NetworkIndicator = "" },
		"destinations":      func(s *SIGTRANConfig) { s.Destinations = []string{"x"} },
		"streams":           func(s *SIGTRANConfig) { s.Streams = 1 },
		"remote":            func(s *SIGTRANConfig) { s.Links[0].Remote = []string{"stp.example"} },
		"port":              func(s *SIGTRANConfig) { s.Links[0].Port = 0 },
		"traffic_mode":      func(s *SIGTRANConfig) { s.Links[0].TrafficMode = "" },
		"timers":            func(s *SIGTRANConfig) { s.Timers.Ack = 0 },
		"no links":          func(s *SIGTRANConfig) { s.Links = nil },
	} {
		c := sigtranConfig(t)
		c.SIGTRAN.Enabled = true
		f(&c.SIGTRAN)
		if _, _, _, err := c.M3UA(); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", want, err)
		} else if err := c.Validate(); err == nil {
			t.Errorf("%s: Validate passed", want)
		}
	}
}

func TestSignallingTransfer(t *testing.T) {
	c := sigtranConfig(t)
	c.SIGTRAN.Enabled = true
	mc, v, _, err := c.M3UA()
	if err != nil {
		t.Fatal(err)
	}
	s, err := NewSignalling(mc, v, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	rel := &isup.Message{Type: isup.REL}
	cause, _ := isup.Cause{Value: 16}.Encode()
	rel.Set(isup.CauseIndicators, cause)
	b, err := isup.Encode(isup.ITU, rel)
	if err != nil {
		t.Fatal(err)
	}
	// CIC 0x123 with the spare bits set: Q.763 §1.2.
	if cic, _ := s.cic([]byte{0x23, 0xf1, 0x0c}); cic != 0x123 {
		t.Errorf("cic %x", cic)
	}
	s.transfer("stp1", m3ua.ProtocolData{SI: 5, Data: append([]byte{0x23, 0x01}, b...)})
	s.transfer("stp1", m3ua.ProtocolData{SI: 5, Data: []byte{0x23, 0x01, 0x0c}}) // REL without its parameters
	s.transfer("stp1", m3ua.ProtocolData{SI: 5, Data: []byte{0x23}})
	s.transfer("stp1", m3ua.ProtocolData{SI: 3, Data: []byte{0x09}})
	if s.Counters.ISUP.Load() != 1 || s.Counters.BadISUP.Load() != 2 || s.Counters.OtherUser.Load() != 1 {
		t.Errorf("counters %d %d %d", s.Counters.ISUP.Load(), s.Counters.BadISUP.Load(), s.Counters.OtherUser.Load())
	}
	if st := s.Status(); len(st.Links) != 1 || st.Links[0].State != "down" || st.PointCode != "0-1-1" {
		t.Errorf("status %+v", st)
	}
}
