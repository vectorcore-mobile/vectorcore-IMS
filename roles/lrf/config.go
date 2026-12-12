package lrf

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"vectorcore-ims/internal/config"
	"vectorcore-ims/internal/proxy"
	"vectorcore-ims/internal/sip"
)

// RestartPaths are the settings put in use only at start.
var RestartPaths = []string{"log.file", "shutdown_timeout", "sip.listen", "sip.max_message_bytes",
	"sip.max_tcp_connections", "sip.tcp_idle_timeout", "sip.tcp_connect_timeout", "sip.tcp_write_timeout",
	"sip.tcp_queue", "transactions", "ims.host"}

// Config is the LRF configuration file. Every field is required.
type Config struct {
	Log             Log                 `yaml:"log"`
	ShutdownTimeout config.Duration     `yaml:"shutdown_timeout"`
	SIP             config.SIP          `yaml:"sip"`
	Transactions    config.Transactions `yaml:"transactions"`
	IMS             struct {
		Host    string   `yaml:"host"`
		Trusted []string `yaml:"trusted"`
		IOI     string   `yaml:"ioi"`
	} `yaml:"ims"`
	Routes   []RouteConfig `yaml:"routes"`
	Location struct {
		Enabled        *bool `yaml:"enabled"`
		AddWhenPresent *bool `yaml:"add_when_present"`
	} `yaml:"location"`
	GMLC GMLCConfig `yaml:"gmlc"`
}

// Log is the log section: the LRF has no API, so no records are kept for one.
type Log struct {
	Level string  `yaml:"level" enum:"debug,info,warn,error"`
	File  *string `yaml:"file"` // "" for none
}

// LevelValue returns the level of a validated section.
func (l Log) LevelValue() slog.Level {
	var v slog.Level
	_ = v.UnmarshalText([]byte(l.Level))
	return v
}

// RouteConfig is the PSAPs of one emergency service URN, in order.
type RouteConfig struct {
	URN   string   `yaml:"urn"`
	PSAPs []string `yaml:"psaps"`
}

// GMLCConfig is the gmlc section: the MLP (OMA MLP 3.5, Le) server of the
// GMLC. With location.enabled false it may be left out.
type GMLCConfig struct {
	URL      string          `yaml:"url"`
	ClientID string          `yaml:"client_id"`
	Password string          `yaml:"password"`
	Timeout  config.Duration `yaml:"timeout"`
}

// Settings returns the LRF settings, or an error for a bad value.
func (c *Config) Settings() (Settings, error) {
	s := Settings{Host: c.IMS.Host, IOI: c.IMS.IOI, Routes: map[string][]string{},
		GMLC: GMLC{URL: c.GMLC.URL, ClientID: c.GMLC.ClientID, Password: c.GMLC.Password, Timeout: time.Duration(c.GMLC.Timeout)}}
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
	if c.Location.Enabled == nil || c.Location.AddWhenPresent == nil {
		return s, errors.New("location.enabled and location.add_when_present are required")
	}
	s.Locate, s.AddWhenPresent = *c.Location.Enabled, *c.Location.AddWhenPresent
	for _, r := range c.Routes {
		urn := strings.ToLower(r.URN)
		if _, dup := s.Routes[urn]; dup {
			return s, fmt.Errorf("routes: %s is listed twice", r.URN)
		}
		s.Routes[urn] = r.PSAPs
	}
	return s, s.Validate()
}

// ProxyConfig returns the proxy settings: the proxy layer is used only to
// answer (Decision.Reject). RFC 5031 — the Request-URI may be a service URN.
func (c *Config) ProxyConfig() proxy.Config {
	return proxy.Config{TimerC: time.Duration(c.Transactions.TimerC), Schemes: []string{"sip", "sips", "tel", "urn"}}
}

// Validate reports every problem at once.
func (c *Config) Validate() error {
	errs := []error{c.SIP.Validate(), c.Transactions.Validate()}
	if err := new(slog.Level).UnmarshalText([]byte(c.Log.Level)); err != nil || c.Log.Level == "" {
		errs = append(errs, errors.New("log.level must be debug, info, warn or error"))
	}
	if c.Log.File == nil {
		errs = append(errs, errors.New(`log.file must be a path, or "" for none`))
	}
	if c.ShutdownTimeout <= 0 {
		errs = append(errs, errors.New("shutdown_timeout must be positive"))
	}
	if _, err := c.Settings(); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// Settings are the LRF's own settings.
type Settings struct {
	Addr    netip.AddrPort // our SIP address
	Host    string         // our name: a Route with it names us
	Trusted []netip.Prefix // the E-CSCFs that may ask us
	// IOI names our network: the type 3 "term-ioi" of TS 24.229 §5.12.2
	// item 3.
	IOI string
	// Routes maps a service URN (lower case) to its PSAPs, in order: the
	// "network operator policy" of §5.12.2 item 2.
	Routes map[string][]string
	// Locate asks the GMLC for the caller's location.
	Locate bool
	// AddWhenPresent adds the network's location also to a request that
	// already has one. RFC 6442 §4.1: "A SIP intermediary SHOULD NOT add
	// location to a SIP request that already contains location."
	AddWhenPresent bool
	GMLC           GMLC
}

// GMLC is where and how the location is asked for.
type GMLC struct {
	URL, ClientID, Password string
	Timeout                 time.Duration // the whole HTTP exchange
}

const urnSOS = "urn:service:sos"

// isSOS reports a service URN with the top-level service type "sos"
// (RFC 5031 §3, §4.2). Lower case expected.
func isSOS(urn string) bool {
	return urn == urnSOS || strings.HasPrefix(urn, urnSOS+".") && len(urn) > len(urnSOS)+1
}

// maxPSAPs bounds a route, so that each PSAP gets its own q-value
// (RFC 3261 §20.10: q is 0 to 1 with up to three decimals; we use steps of
// 0.1 from 1.0).
const maxPSAPs = 10

// Validate reports every problem at once.
func (s Settings) Validate() error {
	var errs []error
	bad := func(cond bool, text string) {
		if cond {
			errs = append(errs, errors.New(text))
		}
	}
	bad(s.Host == "", "ims.host is required")
	bad(len(s.Trusted) == 0, "ims.trusted must list the E-CSCFs")
	bad(s.IOI == "" || !sip.IsToken(s.IOI), "ims.ioi must be a token, such as a domain name")
	bad(s.Routes[urnSOS] == nil, "routes needs urn:service:sos: other URNs without a route use it")
	for urn, list := range s.Routes {
		bad(!isSOS(urn), "routes: "+urn+" is not an emergency service URN")
		bad(len(list) == 0 || len(list) > maxPSAPs, fmt.Sprintf("routes: %s needs 1 to %d PSAPs", urn, maxPSAPs))
		for _, p := range list {
			u, err := sip.ParseURI(p)
			_, lr := u.Params.Get("lr")
			// The E-CSCF puts it on top of the Route list (TS 24.229 §5.11.3 a)):
			// loose routing (RFC 3261 §16.12).
			bad(err != nil || !u.IsSIP() || u.Host == "" || !lr || u.Headers != "",
				"routes "+urn+": "+p+" must be a sip: URI with lr and no headers")
		}
	}
	if s.Locate {
		u, err := url.Parse(s.GMLC.URL)
		bad(err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "", "gmlc.url must be an http or https URL")
		bad(s.GMLC.ClientID == "" || s.GMLC.Password == "", "gmlc.client_id and gmlc.password are required")
		bad(s.GMLC.Timeout < time.Second, "gmlc.timeout must be at least 1s (MLP resp_timer is in whole seconds)")
	}
	return errors.Join(errs...)
}
