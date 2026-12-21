package mgcf

import (
	"context"
	"log/slog"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"

	"vectorcore-ims/internal/h248"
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
	// A group's gateway must be a megaco gateway.
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), `"mgw1" is no megaco gateway`) {
		t.Fatal(err)
	}
	c.MEGACO.Enabled = true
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

func TestMEGACOConfig(t *testing.T) {
	c := sigtranConfig(t)
	if _, on, err := c.H248(); on || err != nil {
		t.Fatalf("off in the example: %v %v", on, err)
	}
	c.MEGACO.Enabled = true
	hc, on, err := c.H248()
	if !on || err != nil {
		t.Fatal(on, err)
	}
	if hc.MID != "<mgcf.example.net>" || hc.Version != 2 || hc.Port != 2944 || hc.Streams != 1 || hc.Timers.Long != 30*time.Second ||
		hc.Timers.PendingLimit != 5 || hc.Gateways[0].Name != "mgw1" || hc.Profiles[0] != "threegimscsiw/7" {
		t.Fatalf("%+v", hc)
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	m, err := NewMedia(hc, slog.New(slog.DiscardHandler))
	if err != nil || m.Controller().Gateway("mgw1") == nil {
		t.Fatal(err)
	}
	for want, f := range map[string]func(*MEGACOConfig){
		"listen":   func(x *MEGACOConfig) { x.Listen = []string{"host"} },
		"port":     func(x *MEGACOConfig) { x.Port = 0 },
		"streams":  func(x *MEGACOConfig) { x.Streams = 0 },
		"gateways": func(x *MEGACOConfig) { x.Gateways = nil },
		"addresses": func(x *MEGACOConfig) {
			x.Gateways = []MediaGateway{{Name: "a", Addresses: []string{"x"}}}
		},
		"long must be longer": func(x *MEGACOConfig) { x.Timers.Long = x.Timers.Max },
		"profile":             func(x *MEGACOConfig) { x.Profiles = []string{"nover"} },
		"mid":                 func(x *MEGACOConfig) { x.MID = "" },
	} {
		c := sigtranConfig(t)
		c.MEGACO.Enabled = true
		f(&c.MEGACO)
		if _, _, err := c.H248(); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", want, err)
		} else if err := c.Validate(); err == nil {
			t.Errorf("%s: Validate passed", want)
		}
	}
}

func TestMediaHandler(t *testing.T) {
	c := sigtranConfig(t)
	c.MEGACO.Enabled = true
	hc, _, _ := c.H248()
	m, err := NewMedia(hc, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	msg, err := h248.Parse([]byte(`!/2 mg T=1{C=-{N=TDM/1/1{OE=1{g/sc}}},C=5{O-MF=a,N=b{OE=1{g/sc}}},C=6{MV=x,N=c}}`))
	if err != nil {
		t.Fatal(err)
	}
	acts, e := m.handle(context.Background(), m.Controller().Gateway("mgw1"), msg.Transactions[0])
	if e != nil || len(acts) != 3 || acts[0].Commands[0].Terms[0] != "TDM/1/1" || acts[1].Error != nil || len(acts[1].Commands) != 1 ||
		acts[2].Error == nil || acts[2].Error.Code != 501 || len(acts[2].Commands) != 0 || m.Notifies.Load() != 2 {
		t.Fatalf("%+v %+v %+v", acts[0], acts[1], acts[2])
	}
	m.event(h248.Event{Kind: h248.EventTermination})
	if m.Terminated.Load() != 1 {
		t.Fatal("not counted")
	}
}
