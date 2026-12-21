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
	// 0-1-2 is both a destination and the exchange of the circuits: once.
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
		"isup_timers":       func(s *SIGTRANConfig) { s.ISUPTimers.T12 = 0 },
		"cics":              func(s *SIGTRANConfig) { s.Circuits[0].CICs = []string{"a-b"} },
		"0 to 4095":         func(s *SIGTRANConfig) { s.Circuits[0].CICs = []string{"4000-4100"} },
		"circuits[0]":       func(s *SIGTRANConfig) { s.Circuits[0].PointCode = "9-9-9" },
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
	cc, err := c.Circuits(mc.Format, v, mc.PointCode)
	if err != nil {
		t.Fatal(err)
	}
	s, err := NewSignalling(mc, cc, slog.New(slog.DiscardHandler))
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
	// A REL on circuit 5 of exchange 0-1-2 goes to the call layer (counted).
	s.transfer("stp1", m3ua.ProtocolData{OPC: 10, SI: 5, Data: append([]byte{0x05, 0x00}, b...)})
	s.transfer("stp1", m3ua.ProtocolData{OPC: 10, SI: 5, Data: []byte{0x05, 0x00, 0x0c}}) // REL without its parameters
	s.transfer("stp1", m3ua.ProtocolData{OPC: 10, SI: 5, Data: []byte{0x23}})
	s.transfer("stp1", m3ua.ProtocolData{OPC: 10, SI: 3, Data: []byte{0x09}})
	if s.Counters.ISUP.Load() != 1 || s.Counters.BadISUP.Load() != 2 || s.Counters.OtherUser.Load() != 1 || s.Counters.Calls.Load() != 1 {
		t.Errorf("counters %d %d %d %d", s.Counters.ISUP.Load(), s.Counters.BadISUP.Load(), s.Counters.OtherUser.Load(), s.Counters.Calls.Load())
	}
	if st := s.Status(); len(st.Links) != 1 || st.Links[0].State != "down" || st.PointCode != "0-1-1" {
		t.Errorf("status %+v", st)
	}
	// MTP pause and resume reach the circuits: Resume starts the reset at start.
	s.mtpEvent(m3ua.Event{Kind: m3ua.EventResume, PC: 10})
	if st := s.Circuits().Status(); len(st) != 1 || st[0].Circuits != 31 || st[0].Resetting != 31 || !st[0].Reachable {
		t.Errorf("circuits %+v", st)
	}
	s.mtpEvent(m3ua.Event{Kind: m3ua.EventPause, PC: 10})
	s.mtpEvent(m3ua.Event{Kind: m3ua.EventUserPart, PC: 10, User: 5, Cause: 1})
	if st := s.Circuits().Status(); st[0].Reachable {
		t.Errorf("circuits %+v", st)
	}
}
