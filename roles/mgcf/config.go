package mgcf

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"vectorcore-ims/internal/circuit"
	"vectorcore-ims/internal/config"
	"vectorcore-ims/internal/h248"
	"vectorcore-ims/internal/isup"
	"vectorcore-ims/internal/m3ua"
	"vectorcore-ims/internal/resolve"
	"vectorcore-ims/internal/rtpengine"
	"vectorcore-ims/internal/sip"
	"vectorcore-ims/internal/txn"
)

// RestartPaths are the settings put in use only at start.
var RestartPaths = append(slices.DeleteFunc(slices.Clone(config.CommonRestart), func(p string) bool { return p == "diameter" }),
	"outside.listen", "ims.host", "ims.dns_server", "ims.dns_timeout", "rtpengine", "sigtran", "megaco")

// Config is the MGCF configuration file. config/mgcf.example.yaml says what
// each field is and which may be left out.
type Config struct {
	Log             config.Log      `yaml:"log"`
	ShutdownTimeout config.Duration `yaml:"shutdown_timeout"`
	SIP             config.SIP      `yaml:"sip"` // the inside interface
	Outside         struct {
		Listen string `yaml:"listen"`
	} `yaml:"outside"`
	Transactions config.Transactions `yaml:"transactions"`
	IMS          struct {
		Host       string          `yaml:"host"`
		IOI        string          `yaml:"ioi"`
		Trusted    []string        `yaml:"trusted"`
		DNSServer  string          `yaml:"dns_server"`
		DNSTimeout config.Duration `yaml:"dns_timeout"`
	} `yaml:"ims"`
	Inbound struct {
		ICSCF         []string        `yaml:"icscf"`
		TargetTimeout config.Duration `yaml:"target_timeout"`
	} `yaml:"inbound"`
	Numbers struct {
		CountryCode string `yaml:"country_code"`
	} `yaml:"numbers"`
	Timers struct {
		Answer          config.Duration `yaml:"answer"`
		AddressComplete config.Duration `yaml:"address_complete"`
	} `yaml:"timers"`
	Trunks    []TrunkConfig `yaml:"trunks"`
	RTPEngine struct {
		Enabled      *bool           `yaml:"enabled"`
		Servers      []string        `yaml:"servers"`
		Timeout      config.Duration `yaml:"timeout"`
		Retransmit   config.Duration `yaml:"retransmit"`
		PingInterval config.Duration `yaml:"ping_interval"`
		Codecs       []string        `yaml:"codecs"`
	} `yaml:"rtpengine"`
	SIGTRAN SIGTRANConfig `yaml:"sigtran"`
	MEGACO  MEGACOConfig  `yaml:"megaco"`
	API     config.API    `yaml:"api"`
}

// SIGTRANConfig is ISUP over M3UA to signalling gateways (TS 29.163 §7.2.2).
// Left out or enabled: false, there is none.
type SIGTRANConfig struct {
	Enabled          bool     `yaml:"enabled"`
	PointCode        string   `yaml:"point_code"`
	Variant          string   `yaml:"variant"`
	NetworkIndicator string   `yaml:"network_indicator"`
	Destinations     []string `yaml:"destinations"`
	Streams          int      `yaml:"streams"`
	Timers           struct {
		Ack       config.Duration `yaml:"ack"`
		Connect   config.Duration `yaml:"connect"`
		Reconnect config.Duration `yaml:"reconnect"`
		Beat      config.Duration `yaml:"beat"`
	} `yaml:"timers"`
	Links []SIGTRANLink `yaml:"links"`
	// Circuits are the ISUP circuits to other exchanges, by point code.
	Circuits      []CircuitGroup `yaml:"circuits"`
	UnequippedCIC bool           `yaml:"unequipped_cic"`
	ISUPTimers    struct {
		T1  config.Duration `yaml:"t1"`
		T5  config.Duration `yaml:"t5"`
		T4  config.Duration `yaml:"t4"`
		T12 config.Duration `yaml:"t12"`
		T13 config.Duration `yaml:"t13"`
		T14 config.Duration `yaml:"t14"`
		T15 config.Duration `yaml:"t15"`
		T16 config.Duration `yaml:"t16"`
		T17 config.Duration `yaml:"t17"`
		T18 config.Duration `yaml:"t18"`
		T19 config.Duration `yaml:"t19"`
		T20 config.Duration `yaml:"t20"`
		T21 config.Duration `yaml:"t21"`
		T22 config.Duration `yaml:"t22"`
		T23 config.Duration `yaml:"t23"`
	} `yaml:"isup_timers"`
}

// CircuitGroup is the circuits to one exchange.
type CircuitGroup struct {
	Name      string   `yaml:"name"`
	PointCode string   `yaml:"point_code"`
	CICs      []string `yaml:"cics"`
	// Gateway is the media gateway (megaco.gateways) that has these circuits,
	// Terminations their TDM termination names in CIC order: for calls.
	Gateway      string   `yaml:"gateway"`
	Terminations []string `yaml:"terminations"`
}

// Circuits returns the circuit settings; Send, OnMessage and the rest are left
// for the caller.
func (c *Config) Circuits(format m3ua.Format, variant isup.Variant, own m3ua.PointCode) (circuit.Config, error) {
	x := c.SIGTRAN
	t := x.ISUPTimers
	d := func(v config.Duration) time.Duration { return time.Duration(v) }
	cc := circuit.Config{Variant: variant, OwnPC: uint32(own), UCIC: x.UnequippedCIC, Timers: circuit.Timers{
		T1: d(t.T1), T5: d(t.T5), T4: d(t.T4), T12: d(t.T12), T13: d(t.T13), T14: d(t.T14), T15: d(t.T15), T16: d(t.T16), T17: d(t.T17),
		T18: d(t.T18), T19: d(t.T19), T20: d(t.T20), T21: d(t.T21), T22: d(t.T22), T23: d(t.T23)}}
	var errs []error
	if err := cc.Timers.Check(); err != nil {
		errs = append(errs, fmt.Errorf("sigtran.isup_timers: %w", err))
	}
	for i, g := range x.Circuits {
		where := fmt.Sprintf("sigtran.circuits[%d] (%s)", i, g.Name)
		pc, err := m3ua.ParsePointCode(format, g.PointCode)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s.point_code: %w", where, err))
		}
		grp := circuit.Group{Name: g.Name, DPC: uint32(pc)}
		for _, v := range g.CICs {
			a, b, found := strings.Cut(v, "-")
			if !found {
				b = a
			}
			first, err1 := strconv.ParseUint(a, 10, 16)
			last, err2 := strconv.ParseUint(b, 10, 16)
			if err1 != nil || err2 != nil {
				errs = append(errs, fmt.Errorf(`%s.cics: %q must be a code or "first-last"`, where, v))
				continue
			}
			grp.Ranges = append(grp.Ranges, circuit.Range{First: uint16(first), Last: uint16(last)})
		}
		cc.Groups = append(cc.Groups, grp)
	}
	return cc, errors.Join(errs...)
}

// SIGTRANLink is one SCTP association to a signalling gateway.
type SIGTRANLink struct {
	Name              string   `yaml:"name"`
	Remote            []string `yaml:"remote"`
	Port              int      `yaml:"port"`
	Local             []string `yaml:"local"`
	LocalPort         int      `yaml:"local_port"`
	RoutingContext    *uint32  `yaml:"routing_context"`
	NetworkAppearance *uint32  `yaml:"network_appearance"`
	ASPIdentifier     *uint32  `yaml:"asp_identifier"`
	TrafficMode       string   `yaml:"traffic_mode"`
}

// MEGACOConfig is H.248 toward media gateways (TS 29.332).
type MEGACOConfig struct {
	Enabled  bool           `yaml:"enabled"`
	MID      string         `yaml:"mid"`
	Version  int            `yaml:"version"`
	Listen   []string       `yaml:"listen"`
	Port     int            `yaml:"port"`
	Streams  int            `yaml:"streams"`
	Profiles []string       `yaml:"profiles"`
	Gateways []MediaGateway `yaml:"gateways"`
	// Codecs the gateways take on their IP side, for calls over circuits
	// (TS 29.163 §9.2.3.3.3: "derive from configuration data"), preferred first.
	Codecs []string `yaml:"codecs"`
	Timers struct {
		Retransmit     config.Duration `yaml:"retransmit"`
		RetransmitLong config.Duration `yaml:"retransmit_long"`
		Max            config.Duration `yaml:"max"`
		Pending        config.Duration `yaml:"pending"`
		PendingLimit   int             `yaml:"pending_limit"`
		ReplyPending   config.Duration `yaml:"reply_pending"`
		Long           config.Duration `yaml:"long"`
		RestoreWait    config.Duration `yaml:"restore_wait"`
	} `yaml:"timers"`
}

// MediaGateway is a gateway allowed to connect.
type MediaGateway struct {
	Name      string   `yaml:"name"`
	Addresses []string `yaml:"addresses"`
}

// H248 returns the H.248 controller settings, or ok false when MEGACO is
// off. Handler and the callbacks are left for the caller.
func (c *Config) H248() (cfg h248.Config, ok bool, err error) {
	x := c.MEGACO
	if !x.Enabled {
		return cfg, false, nil
	}
	var errs []error
	bad := func(format string, a ...any) { errs = append(errs, fmt.Errorf("megaco."+format, a...)) }
	addrs := func(where string, l []string) []netip.Addr {
		var out []netip.Addr
		for _, v := range l {
			a, err := netip.ParseAddr(v)
			if err != nil {
				bad("%s: %v", where, err)
				continue
			}
			out = append(out, a)
		}
		return out
	}
	t := x.Timers
	d := func(v config.Duration) time.Duration { return time.Duration(v) }
	cfg = h248.Config{MID: x.MID, Version: x.Version, Listen: addrs("listen", x.Listen), Profiles: x.Profiles,
		Timers: h248.Timers{Retransmit: d(t.Retransmit), RetransmitLong: d(t.RetransmitLong), Max: d(t.Max), Pending: d(t.Pending),
			PendingLimit: t.PendingLimit, ReplyPending: d(t.ReplyPending), Long: d(t.Long), RestoreWait: d(t.RestoreWait)}}
	if x.Port < 1 || x.Port > math.MaxUint16 {
		bad("port must be 1 to 65535")
	}
	if x.Streams < 1 || x.Streams > math.MaxUint16 {
		bad("streams must be 1 to 65535")
	}
	cfg.Port, cfg.Streams = uint16(min(max(x.Port, 0), math.MaxUint16)), uint16(min(max(x.Streams, 0), math.MaxUint16))
	for i, g := range x.Gateways {
		cfg.Gateways = append(cfg.Gateways, h248.GatewayConfig{Name: g.Name, Addrs: addrs(fmt.Sprintf("gateways[%d].addresses", i), g.Addresses)})
	}
	if len(x.Gateways) == 0 {
		bad("gateways: none")
	}
	if len(errs) == 0 {
		cfg.Handler = func(context.Context, *h248.Gateway, *h248.Transaction) ([]*h248.Action, *h248.Error) { return nil, nil }
		if _, err := h248.New(cfg); err != nil {
			errs = append(errs, fmt.Errorf("megaco: %w", err))
		}
		cfg.Handler = nil
	}
	return cfg, true, errors.Join(errs...)
}

// Q.704 §14.2.2 — network indicator codes.
var networkIndicators = map[string]uint8{"international": 0, "spare": 1, "national": 2, "reserved": 3}

// M3UA returns the M3UA settings and the ISUP variant, or ok false when SIGTRAN
// is off. The callbacks are left for the caller.
func (c *Config) M3UA() (cfg m3ua.Config, variant isup.Variant, ok bool, err error) {
	x := c.SIGTRAN
	if !x.Enabled {
		return cfg, 0, false, nil
	}
	var errs []error
	bad := func(format string, a ...any) { errs = append(errs, fmt.Errorf("sigtran."+format, a...)) }
	switch x.Variant {
	case "itu":
		cfg.Format, variant = m3ua.ITU, isup.ITU
	case "ansi":
		cfg.Format, variant = m3ua.ANSI, isup.ANSI
	default:
		bad("variant must be itu or ansi")
	}
	if cfg.PointCode, err = m3ua.ParsePointCode(cfg.Format, x.PointCode); err != nil {
		bad("point_code: %v", err)
	}
	ni, found := networkIndicators[x.NetworkIndicator]
	if !found {
		bad("network_indicator must be international, national, spare or reserved")
	}
	cfg.NI = ni
	for _, d := range x.Destinations {
		pc, err := m3ua.ParsePointCode(cfg.Format, d)
		if err != nil {
			bad("destinations: %v", err)
		}
		cfg.Destinations = append(cfg.Destinations, pc)
	}
	if x.Streams < 2 || x.Streams > math.MaxUint16 {
		bad("streams must be 2 to 65535 (stream 0 carries no DATA)")
	}
	cfg.Streams = uint16(min(max(x.Streams, 0), math.MaxUint16))
	cfg.Timers = m3ua.Timers{Ack: time.Duration(x.Timers.Ack), Connect: time.Duration(x.Timers.Connect),
		Reconnect: time.Duration(x.Timers.Reconnect), Beat: time.Duration(x.Timers.Beat)}
	for i, l := range x.Links {
		where := fmt.Sprintf("links[%d] (%s)", i, l.Name)
		lc := linkFrom(l)
		for _, v := range l.Remote {
			a, err := netip.ParseAddr(v)
			if err != nil {
				bad("%s.remote: %v", where, err)
			}
			lc.Remote = append(lc.Remote, a)
		}
		for _, v := range l.Local {
			a, err := netip.ParseAddr(v)
			if err != nil {
				bad("%s.local: %v", where, err)
			}
			lc.Local = append(lc.Local, a)
		}
		if l.Port < 1 || l.Port > math.MaxUint16 || l.LocalPort < 0 || l.LocalPort > math.MaxUint16 {
			bad("%s: port must be 1 to 65535 and local_port 0 to 65535", where)
		}
		switch l.TrafficMode {
		case "override":
			lc.TrafficMode = m3ua.Override
		case "loadshare":
			lc.TrafficMode = m3ua.Loadshare
		case "broadcast":
			lc.TrafficMode = m3ua.Broadcast
		default:
			bad("%s.traffic_mode must be override, loadshare or broadcast", where)
		}
		cfg.Links = append(cfg.Links, lc)
	}
	if cc, err := c.Circuits(cfg.Format, variant, cfg.PointCode); err != nil {
		errs = append(errs, err)
	} else {
		// Every exchange with circuits is followed.
		for _, g := range cc.Groups {
			if !slices.Contains(cfg.Destinations, m3ua.PointCode(g.DPC)) {
				cfg.Destinations = append(cfg.Destinations, m3ua.PointCode(g.DPC))
			}
		}
		cc.Send = func(uint32, uint8, []byte) error { return nil }
		cc.OnMessage = func(uint32, uint16, *isup.Message) {}
		cc.FormatPC = func(uint32) string { return "" }
		if _, err := circuit.New(cc); err != nil {
			errs = append(errs, fmt.Errorf("sigtran.circuits: %w", err))
		}
	}
	if len(errs) == 0 {
		cfg.OnTransfer = func(string, m3ua.ProtocolData) {} // checked by Check; the caller sets its own
		if err := cfg.Check(); err != nil {
			errs = append(errs, fmt.Errorf("sigtran: %w", err))
		}
		cfg.OnTransfer = nil
	}
	return cfg, variant, true, errors.Join(errs...)
}

// linkFrom copies the values that need no parsing.
func linkFrom(l SIGTRANLink) m3ua.LinkConfig {
	return m3ua.LinkConfig{Name: l.Name, Port: uint16(min(max(l.Port, 0), math.MaxUint16)), LocalPort: uint16(min(max(l.LocalPort, 0), math.MaxUint16)),
		RoutingContext: l.RoutingContext, NetworkAppearance: l.NetworkAppearance, ASPIdentifier: l.ASPIdentifier}
}

// TrunkConfig is one SIP-I trunk.
type TrunkConfig struct {
	Name          string   `yaml:"name"`
	Addresses     []string `yaml:"addresses"`
	URI           string   `yaml:"uri"`
	Variant       string   `yaml:"variant"`
	Prefixes      []string `yaml:"prefixes"`
	Preconditions string   `yaml:"preconditions"`
	HopCounter    int      `yaml:"hop_counter"`
	EarlyMedia    *bool    `yaml:"early_media"`
	Codecs        []string `yaml:"codecs"`
	// Circuits names a sigtran circuit group: the trunk is the SS7 network
	// over those circuits (ISUP over M3UA, speech through a media gateway),
	// and has no addresses or uri.
	Circuits string `yaml:"circuits"`
}

// Settings are the MGCF's own settings.
type Settings struct {
	Inside, Outside netip.AddrPort
	Host, IOI       string
	Trusted         []netip.Prefix // who inside may send calls: the BGCFs
	ICSCF           []string       // calls from trunks, tried in order
	TargetTimeout   time.Duration
	CountryCode     string        // of the network the MGCF is in
	Answer          time.Duration // T9
	AddressComplete time.Duration // Ti/w2
	Trunks          []Trunk
	Media           bool
	Codecs          []string // added to offers sent into the IMS
	Timers          txn.Timers
	DNSTimeout      time.Duration
}

// Trunk is one SIP-I trunk.
type Trunk struct {
	Name       string
	Addresses  []netip.Prefix
	URI        string
	Variant    isup.Variant
	Prefixes   []string // digits after "+"; "" matches every number
	Wait       bool     // hold calls until the caller's preconditions are met
	HopFactor  int      // TS 29.163 table 7; 0: no hop counter
	EarlyMedia bool     // authorise early media without being asked
	Codecs     []string // added to offers sent to the trunk
	Circuits   string   // the circuit group of an SS7 trunk, else ""
}

// ApplyConfig puts the settings of a re-read file in use.
func (x *MGCF) ApplyConfig(c *Config) error {
	set, err := c.Settings()
	if err != nil {
		return err
	}
	return x.Apply(set)
}

// Settings returns the MGCF settings, or an error for a bad value.
func (c *Config) Settings() (Settings, error) {
	s := Settings{Host: c.IMS.Host, IOI: c.IMS.IOI, ICSCF: c.Inbound.ICSCF, TargetTimeout: time.Duration(c.Inbound.TargetTimeout),
		CountryCode: c.Numbers.CountryCode, Answer: time.Duration(c.Timers.Answer), AddressComplete: time.Duration(c.Timers.AddressComplete),
		Timers: c.Transactions.Timers(), DNSTimeout: time.Duration(c.IMS.DNSTimeout),
		Media: c.RTPEngine.Enabled != nil && *c.RTPEngine.Enabled, Codecs: c.RTPEngine.Codecs}
	var err error
	if s.Inside, err = netip.ParseAddrPort(c.SIP.Listen); err != nil {
		return s, fmt.Errorf("sip.listen: %w", err)
	}
	if s.Outside, err = netip.ParseAddrPort(c.Outside.Listen); err != nil {
		return s, fmt.Errorf("outside.listen: %w", err)
	}
	for _, v := range c.IMS.Trusted {
		p, err := config.ParsePrefix(v)
		if err != nil {
			return s, fmt.Errorf("ims.trusted: %w", err)
		}
		s.Trusted = append(s.Trusted, p)
	}
	for i, p := range c.Trunks {
		where := fmt.Sprintf("trunks[%d] (%s)", i, p.Name)
		t := Trunk{Name: p.Name, URI: p.URI, HopFactor: p.HopCounter, Codecs: p.Codecs, Circuits: p.Circuits}
		if p.Circuits != "" {
			if len(p.Addresses) > 0 || p.URI != "" {
				return s, fmt.Errorf("%s: a trunk over circuits has no addresses or uri", where)
			}
			a := ss7Address(p.Circuits)
			p.Addresses = []string{a.Addr().String()}
			t.URI = ss7URI(a)
		}
		for _, v := range p.Addresses {
			a, err := config.ParsePrefix(v)
			if err != nil {
				return s, fmt.Errorf("%s.addresses: %w", where, err)
			}
			t.Addresses = append(t.Addresses, a)
		}
		switch p.Variant {
		case "itu":
			t.Variant = isup.ITU
		case "ansi":
			t.Variant = isup.ANSI
		default:
			return s, fmt.Errorf("%s.variant must be itu or ansi", where)
		}
		switch p.Preconditions {
		case "pass":
		case "wait":
			t.Wait = true
		default:
			return s, fmt.Errorf("%s.preconditions must be pass or wait", where)
		}
		for _, v := range p.Prefixes {
			d, ok := strings.CutPrefix(v, "+")
			if !ok || strings.Trim(d, "0123456789") != "" {
				return s, fmt.Errorf(`%s.prefixes: %q must be "+" and digits`, where, v)
			}
			t.Prefixes = append(t.Prefixes, d)
		}
		if p.EarlyMedia == nil {
			return s, fmt.Errorf("%s.early_media must be true or false", where)
		}
		t.EarlyMedia = *p.EarlyMedia
		s.Trunks = append(s.Trunks, t)
	}
	return s, s.Validate()
}

// maxPool bounds the I-CSCFs: each is tried in turn.
const maxPool = 10

// Validate reports every problem at once.
func (s Settings) Validate() error {
	var errs []error
	bad := func(cond bool, format string, a ...any) {
		if cond {
			errs = append(errs, fmt.Errorf(format, a...))
		}
	}
	bad(s.Host == "", "ims.host is required")
	bad(!sip.IsToken(s.IOI), "ims.ioi must be a token, such as a domain name")
	bad(s.Inside == s.Outside, "outside.listen must differ from sip.listen (another address, or another port)")
	bad(len(s.Trusted) == 0, "ims.trusted must list the BGCFs that send to us")
	bad(len(s.ICSCF) == 0 || len(s.ICSCF) > maxPool, "inbound.icscf needs 1 to %d I-CSCFs", maxPool)
	for _, v := range s.ICSCF {
		u, err := sip.ParseURI(v)
		lr := false
		if err == nil {
			_, lr = u.Params.Get("lr")
		}
		bad(!lr || u.Scheme != "sip" || u.Headers != "", "inbound.icscf: %q must be a sip: URI with lr and no header fields", v)
	}
	bad(s.TargetTimeout <= 0 || s.TargetTimeout >= 64*s.Timers.T1, "inbound.target_timeout must be positive and less than 64 times transactions.t1")
	// E.164 §6.2.1: country codes have one to three digits.
	bad(len(s.CountryCode) < 1 || len(s.CountryCode) > 3 || strings.Trim(s.CountryCode, "0123456789") != "", `numbers.country_code must be 1 to 3 digits, without "+"`)
	bad(s.Answer <= 0, "timers.answer must be positive")
	// TS 29.163 table 19.
	bad(s.AddressComplete < 4*time.Second || s.AddressComplete > 20*time.Second, "timers.address_complete must be 4s to 20s")
	names, prefixes := map[string]bool{}, map[string]string{}
	for i, t := range s.Trunks {
		where := fmt.Sprintf("trunks[%d] (%s)", i, t.Name)
		bad(t.Name == "" || names[t.Name], "%s: a name is required, one per trunk", where)
		names[t.Name] = true
		bad(len(t.Addresses) == 0, "%s: addresses must list where the trunk sends from", where)
		u, err := sip.ParseURI(t.URI)
		bad(err != nil || u.Scheme != "sip" || u.Host == "" || u.Headers != "" || u.HasUser, "%s: uri must be a sip: URI of a host, without user or header fields", where)
		bad(t.HopFactor < 0, "%s: hop_counter must not be negative", where)
		bad(t.Wait && !s.Media, "%s: preconditions: wait needs rtpengine (the MGCF answers the caller with its address)", where)
		bad(len(t.Codecs) > 0 && !s.Media, "%s: codecs need rtpengine", where)
		bad(t.Circuits != "" && (t.Wait || len(t.Codecs) > 0), "%s: a trunk over circuits takes preconditions: pass and no codecs (its media gateway transcodes)", where)
		for _, p := range t.Prefixes {
			bad(prefixes[p] != "", "%s: prefix +%s is also of trunk %s", where, p, prefixes[p])
			prefixes[p] = t.Name
		}
		for j, o := range s.Trunks[:i] {
			for _, a := range t.Addresses {
				for _, b := range o.Addresses {
					bad(a.Overlaps(b), "%s: address %s is also of trunks[%d] (%s)", where, a, j, o.Name)
				}
			}
		}
	}
	return errors.Join(errs...)
}

func (s *Settings) trunkFor(digits string) *Trunk {
	var best *Trunk
	long := -1
	for i := range s.Trunks {
		for _, p := range s.Trunks[i].Prefixes {
			if len(p) > long && strings.HasPrefix(digits, p) {
				best, long = &s.Trunks[i], len(p)
			}
		}
	}
	return best
}

func (s *Settings) trunkAt(a netip.Addr) *Trunk {
	for i := range s.Trunks {
		if within(s.Trunks[i].Addresses, a) {
			return &s.Trunks[i]
		}
	}
	return nil
}

func within(list []netip.Prefix, a netip.Addr) bool {
	a = a.Unmap()
	return slices.ContainsFunc(list, func(p netip.Prefix) bool { return p.Contains(a) })
}

// RTPEngineConfig returns the rtpengine settings.
func (c *Config) RTPEngineConfig() (rtpengine.Config, error) {
	x := c.RTPEngine
	out := rtpengine.Config{Timeout: time.Duration(x.Timeout), Retransmit: time.Duration(x.Retransmit), PingInterval: time.Duration(x.PingInterval)}
	lists := [][]string{x.Codecs}
	for _, t := range c.Trunks {
		lists = append(lists, t.Codecs)
	}
	for _, n := range slices.Concat(lists...) { // any offer may get them: tested at each server
		if !slices.ContainsFunc(out.Codecs, func(v string) bool { return strings.EqualFold(v, n) }) {
			out.Codecs = append(out.Codecs, n)
		}
	}
	for _, v := range x.Servers {
		a, err := netip.ParseAddrPort(v)
		if err != nil {
			return out, fmt.Errorf("rtpengine.servers: %w", err)
		}
		out.Servers = append(out.Servers, a)
	}
	return out, out.Validate()
}

// Resolver returns the DNS client.
func (c *Config) Resolver() resolve.DNS {
	return resolve.NewClient(c.IMS.DNSServer, time.Duration(c.IMS.DNSTimeout))
}

// Validate reports every problem at once.
func (c *Config) Validate() error {
	errs := []error{c.Log.Validate(), c.SIP.Validate(), c.Transactions.Validate(), c.API.Validate()}
	if c.ShutdownTimeout <= 0 {
		errs = append(errs, errors.New("shutdown_timeout must be positive"))
	}
	if _, err := c.Settings(); err != nil {
		errs = append(errs, err)
	}
	if _, err := netip.ParseAddrPort(c.IMS.DNSServer); err != nil {
		errs = append(errs, fmt.Errorf("ims.dns_server: %w", err))
	}
	if c.IMS.DNSTimeout <= 0 {
		errs = append(errs, errors.New("ims.dns_timeout must be positive"))
	}
	if _, _, _, err := c.M3UA(); err != nil {
		errs = append(errs, err)
	}
	if _, _, err := c.H248(); err != nil {
		errs = append(errs, err)
	}
	if _, err := c.CircuitMedia(); err != nil {
		errs = append(errs, err)
	}
	if c.RTPEngine.Enabled == nil {
		errs = append(errs, errors.New("rtpengine.enabled must be true or false"))
	} else if *c.RTPEngine.Enabled {
		if _, err := c.RTPEngineConfig(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// GroupMedia is where the speech of a circuit group is: its media gateway and
// the TDM termination of each circuit (TS 29.163 §9.2.3.3.1: the gateway is
// chosen by the circuit; TS 29.332 §A.6.1.3 names its terminations).
type GroupMedia struct {
	Gateway string
	Terms   map[uint16]string // by CIC
}

// CircuitMedia returns the media of each circuit group that has a gateway,
// and checks the trunks over circuits against sigtran and megaco.
func (c *Config) CircuitMedia() (map[string]GroupMedia, error) {
	out := map[string]GroupMedia{}
	var errs []error
	gws := map[string]bool{}
	for _, g := range c.MEGACO.Gateways {
		gws[g.Name] = true
	}
	for i, g := range c.SIGTRAN.Circuits {
		where := fmt.Sprintf("sigtran.circuits[%d] (%s)", i, g.Name)
		if !c.SIGTRAN.Enabled {
			break
		}
		if g.Gateway == "" {
			if len(g.Terminations) > 0 {
				errs = append(errs, fmt.Errorf("%s: terminations need a gateway", where))
			}
			continue
		}
		if !c.MEGACO.Enabled || !gws[g.Gateway] {
			errs = append(errs, fmt.Errorf("%s.gateway: %q is no megaco gateway", where, g.Gateway))
		}
		var cics []uint16
		for _, v := range g.CICs {
			a, b, found := strings.Cut(v, "-")
			if !found {
				b = a
			}
			first, err1 := strconv.ParseUint(a, 10, 16)
			last, err2 := strconv.ParseUint(b, 10, 16)
			if err1 != nil || err2 != nil {
				continue // reported by Circuits
			}
			for n := first; n <= last && n-first < 1<<14; n++ {
				cics = append(cics, uint16(n))
			}
		}
		terms, err := expandTerms(g.Terminations)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s.terminations: %w", where, err))
			continue
		}
		if len(terms) != len(cics) {
			errs = append(errs, fmt.Errorf("%s.terminations: %d names for %d circuits", where, len(terms), len(cics)))
			continue
		}
		gm := GroupMedia{Gateway: g.Gateway, Terms: map[uint16]string{}}
		for j, cic := range cics {
			gm.Terms[cic] = terms[j]
		}
		out[g.Name] = gm
	}
	for i, t := range c.Trunks {
		if t.Circuits == "" {
			continue
		}
		where := fmt.Sprintf("trunks[%d] (%s)", i, t.Name)
		if _, ok := out[t.Circuits]; !ok || !c.SIGTRAN.Enabled {
			errs = append(errs, fmt.Errorf("%s.circuits: %q is no sigtran circuit group with a gateway", where, t.Circuits))
		}
		if t.Variant != c.SIGTRAN.Variant {
			errs = append(errs, fmt.Errorf("%s.variant must be sigtran's (%s)", where, c.SIGTRAN.Variant))
		}
		for _, o := range c.Trunks[:i] {
			if o.Circuits == t.Circuits {
				errs = append(errs, fmt.Errorf("%s.circuits: group %q is also of trunk %s", where, t.Circuits, o.Name))
			}
		}
	}
	if len(out) > 0 {
		if _, err := mgwCodecs(c.MEGACO.Codecs); err != nil {
			errs = append(errs, fmt.Errorf("megaco.codecs: %w", err))
		}
	}
	return out, errors.Join(errs...)
}

// expandTerms reads termination names: "tdm/e1_1/1-31" is tdm/e1_1/1 to
// tdm/e1_1/31, the last level a channel or a range of them (TS 29.332
// §A.6.1.3.1.2; leading zeroes are not allowed in its numbers).
func expandTerms(list []string) ([]string, error) {
	var out []string
	for _, v := range list {
		i := strings.LastIndexByte(v, '/')
		if i < 1 || strings.ContainsAny(v, " *$,{}") {
			return nil, fmt.Errorf("%q must be a path such as tdm/e1_1/1-31", v)
		}
		a, b, found := strings.Cut(v[i+1:], "-")
		if !found {
			b = a
		}
		first, err1 := strconv.ParseUint(a, 10, 16)
		last, err2 := strconv.ParseUint(b, 10, 16)
		if err1 != nil || err2 != nil || first > last || len(a) > 1 && a[0] == '0' || len(b) > 1 && b[0] == '0' {
			return nil, fmt.Errorf("%q: the last level must be a channel or first-last, without leading zeroes", v)
		}
		for n := first; n <= last; n++ {
			out = append(out, v[:i+1]+strconv.FormatUint(n, 10))
		}
	}
	return out, nil
}
