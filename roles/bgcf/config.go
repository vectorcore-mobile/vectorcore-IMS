package bgcf

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"time"

	"vectorcore-ims/internal/config"
	"vectorcore-ims/internal/proxy"
	"vectorcore-ims/internal/resolve"
	"vectorcore-ims/internal/sip"
	"vectorcore-ims/internal/txn"
)

// RestartPaths are the settings put in use only at start (the rest apply when
// the file is saved or re-read): the address and name, and DNS.
var RestartPaths = append(slices.DeleteFunc(slices.Clone(config.CommonRestart), func(p string) bool { return p == "diameter" }),
	"ims.host", "ims.dns_server", "ims.dns_timeout")

// Config is the BGCF configuration file. Every field is required.
type Config struct {
	Log             config.Log          `yaml:"log"`
	ShutdownTimeout config.Duration     `yaml:"shutdown_timeout"`
	SIP             config.SIP          `yaml:"sip"`
	Transactions    config.Transactions `yaml:"transactions"`
	IMS             struct {
		Host       string          `yaml:"host"`
		Trusted    []string        `yaml:"trusted"`
		DNSServer  string          `yaml:"dns_server"`
		DNSTimeout config.Duration `yaml:"dns_timeout"`
	} `yaml:"ims"`
	Routing struct {
		TargetTimeout config.Duration `yaml:"target_timeout"`
		LocalNumbers  *string         `yaml:"local_numbers"`
		Routes        []RouteConfig   `yaml:"routes"`
	} `yaml:"routing"`
	API config.API `yaml:"api"`
}

// RouteConfig is one route: a pattern and the exits tried in order.
type RouteConfig struct {
	Match   string         `yaml:"match"`
	Targets []TargetConfig `yaml:"targets"`
}

// TargetConfig is one exit.
type TargetConfig struct {
	URI  string `yaml:"uri"`
	BGCF bool   `yaml:"bgcf"`
	IBCF string `yaml:"ibcf"`
}

// ApplyConfig puts the settings of a re-read file in use.
func (b *BGCF) ApplyConfig(c *Config) error {
	set, err := c.Settings()
	if err != nil {
		return err
	}
	return b.Apply(set)
}

// Settings returns the BGCF settings, or an error for a bad value.
func (c *Config) Settings() (Settings, error) {
	s := Settings{Host: c.IMS.Host, TargetTimeout: time.Duration(c.Routing.TargetTimeout),
		Timers: c.Transactions.Timers(), DNSTimeout: time.Duration(c.IMS.DNSTimeout)}
	var err error
	if s.Addr, err = netip.ParseAddrPort(c.SIP.Listen); err != nil {
		return s, fmt.Errorf("sip.listen: %w", err)
	}
	for _, v := range c.IMS.Trusted {
		p, err := config.ParsePrefix(v)
		if err != nil {
			return s, fmt.Errorf("ims.trusted: %w", err)
		}
		s.Trusted = append(s.Trusted, p)
	}
	if c.Routing.LocalNumbers == nil {
		return s, errors.New(`routing.local_numbers must be a SIP URI, or "" to refuse local numbers`)
	}
	s.LocalNumbers = *c.Routing.LocalNumbers
	if s.Routes, err = CompileRoutes(c.Routing.Routes); err != nil {
		return s, err
	}
	return s, s.Validate()
}

// CompileRoutes turns the routes of the file into the route table.
func CompileRoutes(list []RouteConfig) ([]Route, error) {
	var out []Route
	for i, r := range list {
		// POSIX leftmost-longest, as the S-CSCF's static rules.
		re, err := regexp.CompilePOSIX(r.Match)
		if err != nil {
			return nil, fmt.Errorf("routing.routes[%d].match: %w", i, err)
		}
		rt := Route{Match: r.Match, re: re}
		for _, t := range r.Targets {
			rt.Targets = append(rt.Targets, Target(t))
		}
		out = append(out, rt)
	}
	return out, nil
}

// ProxyConfig returns the proxy settings. No option tags are supported. The
// BGCF routes telephone numbers: tel URIs and SIP URIs with user=phone.
func (c *Config) ProxyConfig() proxy.Config {
	return proxy.Config{TimerC: time.Duration(c.Transactions.TimerC), Schemes: []string{"sip", "sips", "tel"}}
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
	return errors.Join(errs...)
}

// Settings are the BGCF's own settings.
type Settings struct {
	Addr netip.AddrPort // our SIP address
	Host string         // our name: a Route with it names us
	// Trusted lists who may send to us: the S-CSCFs, E-CSCFs and I-CSCFs (a
	// transit route, TS 24.229 §5.3.2.1).
	Trusted []netip.Prefix
	// TargetTimeout: an exit that has sent no response at all by then is
	// given up and the next tried (local policy, operator decision
	// 2026-12-12).
	TargetTimeout time.Duration
	// LocalNumbers is where a number in local format goes (TS 24.229 §5.6.2:
	// "any appropriate entity in its own network"); "" refuses it.
	LocalNumbers string
	// Routes are tried in order; the first whose pattern matches is used.
	Routes     []Route
	Timers     txn.Timers
	DNSTimeout time.Duration
}

// Route is one entry of the route table.
type Route struct {
	Match   string // the pattern as configured
	re      *regexp.Regexp
	Targets []Target
}

// Target is one exit (TS 23.228 §4.6.4): an MGCF, another network's BGCF or
// I-CSCF, or "another IP destination".
type Target struct {
	URI string // SIP URI with lr, put on top of the Route list
	// BGCF: the exit is a BGCF or "an entity that implements the additional
	// routeing functionality", which keeps P-Served-User (§5.6.2).
	BGCF bool
	// IBCF, if set, is the SIP URI with lr of an IBCF of ours the request
	// goes through to the exit (§5.6.2: "to an IBCF in its own network, if
	// local policy requires IBCF capabilities towards another network"):
	// Route: <IBCF>, <URI>.
	IBCF string
}

// maxTargets bounds the exits of one route: each is tried in turn.
const maxTargets = 10

// Validate reports every problem at once.
func (s Settings) Validate() error {
	var errs []error
	bad := func(cond bool, text string) {
		if cond {
			errs = append(errs, errors.New(text))
		}
	}
	bad(s.Host == "", "ims.host is required")
	bad(len(s.Trusted) == 0, "ims.trusted must list the S-CSCFs, E-CSCFs and I-CSCFs that send to us")
	// Longer than timer B (RFC 3261 §17.1.1.2: 64*T1) would never fire.
	bad(s.TargetTimeout <= 0 || s.TargetTimeout >= 64*s.Timers.T1, "routing.target_timeout must be positive and less than 64 times transactions.t1")
	bad(s.LocalNumbers != "" && !looseSIP(s.LocalNumbers), "routing.local_numbers must be \"\" or a sip: URI with lr")
	for i, r := range s.Routes {
		bad(r.re == nil, fmt.Sprintf("routing.routes[%d]: no pattern", i))
		bad(len(r.Targets) == 0 || len(r.Targets) > maxTargets, fmt.Sprintf("routing.routes[%d] (%s) needs 1 to %d targets", i, r.Match, maxTargets))
		for _, t := range r.Targets {
			bad(!looseSIP(t.URI), fmt.Sprintf("routing.routes[%d]: target %q must be a sip: URI with lr and no header fields", i, t.URI))
			bad(t.IBCF != "" && !looseSIP(t.IBCF), fmt.Sprintf("routing.routes[%d]: target %q: ibcf must be \"\" or a sip: URI with lr and no header fields", i, t.URI))
		}
	}
	if err := s.Timers.Validate(); err != nil {
		errs = append(errs, fmt.Errorf("transactions: %w", err))
	}
	bad(s.DNSTimeout <= 0, "ims.dns_timeout must be positive")
	return errors.Join(errs...)
}

// looseSIP checks a SIP URI used as a Route entry: loose routing (RFC 3261
// §16.12), so the Request-URI stays as it is (§5.6.2: the BGCF "may leave
// the received Request-URI unmodified").
func looseSIP(v string) bool {
	u, err := sip.ParseURI(v)
	_, lr := u.Params.Get("lr")
	return err == nil && u.IsSIP() && u.Host != "" && lr && u.Headers == ""
}
