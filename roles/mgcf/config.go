package mgcf

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"vectorcore-ims/internal/config"
	"vectorcore-ims/internal/isup"
	"vectorcore-ims/internal/resolve"
	"vectorcore-ims/internal/rtpengine"
	"vectorcore-ims/internal/sip"
	"vectorcore-ims/internal/txn"
)

// RestartPaths are the settings put in use only at start.
var RestartPaths = append(slices.DeleteFunc(slices.Clone(config.CommonRestart), func(p string) bool { return p == "diameter" }),
	"outside.listen", "ims.host", "ims.dns_server", "ims.dns_timeout", "rtpengine")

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
	API config.API `yaml:"api"`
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
		t := Trunk{Name: p.Name, URI: p.URI, HopFactor: p.HopCounter, Codecs: p.Codecs}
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
	if c.RTPEngine.Enabled == nil {
		errs = append(errs, errors.New("rtpengine.enabled must be true or false"))
	} else if *c.RTPEngine.Enabled {
		if _, err := c.RTPEngineConfig(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
