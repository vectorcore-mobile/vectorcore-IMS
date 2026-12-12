package ecscf

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"vectorcore-ims/internal/config"
	"vectorcore-ims/internal/proxy"
	"vectorcore-ims/internal/resolve"
	"vectorcore-ims/internal/sip"
	"vectorcore-ims/internal/txn"
)

// RestartPaths are the settings put in use only at start (the rest apply when
// the file is saved or re-read): the address and name, DNS, the heartbeat
// interval and the additional data server.
var RestartPaths = append(slices.DeleteFunc(slices.Clone(config.CommonRestart), func(p string) bool { return p == "diameter" }), "ims.host", "ims.dns_server", "ims.dns_timeout",
	"emergency.heartbeat", "additional_data.enabled", "additional_data.listen", "additional_data.url",
	"additional_data.cert_file", "additional_data.key_file")

// ApplyConfig puts the settings of a re-read file in use.
func (e *ECSCF) ApplyConfig(c *Config) error {
	set, err := c.Settings()
	if err != nil {
		return err
	}
	return e.Apply(set)
}

// Config is the E-CSCF configuration file. Every field is required.
type Config struct {
	Log             config.Log          `yaml:"log"`
	ShutdownTimeout config.Duration     `yaml:"shutdown_timeout"`
	SIP             config.SIP          `yaml:"sip"`
	Transactions    config.Transactions `yaml:"transactions"`
	IMS             struct {
		Host       string          `yaml:"host"`
		Trusted    []string        `yaml:"trusted"`
		IOI        string          `yaml:"ioi"`
		DNSServer  string          `yaml:"dns_server"`
		DNSTimeout config.Duration `yaml:"dns_timeout"`
	} `yaml:"ims"`
	Emergency struct {
		Numbers      map[string]string `yaml:"numbers"`
		AnswerNumber string            `yaml:"answer_number"`
		CPC          *bool             `yaml:"cpc"`
		OLI          *string           `yaml:"oli"`
		PSAPTimeout  config.Duration   `yaml:"psap_timeout"`
		MaxRedirects *int              `yaml:"max_redirects"`
		Heartbeat    *config.Duration  `yaml:"heartbeat"`
		Routes       []RouteConfig     `yaml:"routes"`
		LRF          LRFConfig         `yaml:"lrf"`
	} `yaml:"emergency"`
	AdditionalData AdditionalDataConfig `yaml:"additional_data"`
	Calls          struct {
		ForgetAfter  config.Duration `yaml:"forget_after"`
		AdminRelease *bool           `yaml:"admin_release"`
	} `yaml:"calls"`
	API config.API `yaml:"api"`
}

// RouteConfig is the PSAPs of one emergency service URN, tried in order.
type RouteConfig struct {
	URN     string         `yaml:"urn"`
	Targets []TargetConfig `yaml:"targets"`
}

// TargetConfig is one PSAP: psap (with ibcf and plain_urn optional), or tel
// with bgcf.
type TargetConfig struct {
	PSAP     string `yaml:"psap"`
	IBCF     string `yaml:"ibcf"`
	PlainURN bool   `yaml:"plain_urn"`
	Tel      string `yaml:"tel"`
	BGCF     string `yaml:"bgcf"`
}

// LRFConfig is the emergency.lrf section (TS 24.229 §5.11.3). With enabled
// false the rest may be left out.
type LRFConfig struct {
	Enabled         *bool           `yaml:"enabled"`
	URI             string          `yaml:"uri"`
	Timeout         config.Duration `yaml:"timeout"`
	LocationByValue *bool           `yaml:"location_by_value"`
}

// AdditionalDataConfig is the additional_data section (RFC 7852). With
// enabled false the rest may be left out.
type AdditionalDataConfig struct {
	Enabled            *bool           `yaml:"enabled"`
	Listen             string          `yaml:"listen"`
	URL                string          `yaml:"url"`
	CertFile           string          `yaml:"cert_file"`
	KeyFile            string          `yaml:"key_file"`
	Keep               config.Duration `yaml:"keep"`
	ProviderName       string          `yaml:"provider_name"`
	ProviderID         string          `yaml:"provider_id"`
	ProviderIDSeries   string          `yaml:"provider_id_series" enum:"NENA,EENA,domain"`
	ContactURI         string          `yaml:"contact_uri"`
	Languages          []string        `yaml:"languages"`
	ServiceType        string          `yaml:"service_type" enum:"wireless,coin,one-way,temp,MLTS-hosted,MLTS-local,sensor-unattended,sensor-attended,POTS,OTT,digital,OPX,relay"`
	ServiceMobility    string          `yaml:"service_mobility" enum:"Mobile,Fixed,Nomadic,Unknown"`
	ServiceEnvironment string          `yaml:"service_environment" enum:",Business,Residence,Unknown"`
}

// Settings returns the E-CSCF settings, or an error for a bad value.
func (c *Config) Settings() (Settings, error) {
	s := Settings{Host: c.IMS.Host, IOI: c.IMS.IOI, Timers: c.Transactions.Timers(),
		DNSTimeout: time.Duration(c.IMS.DNSTimeout), Numbers: c.Emergency.Numbers,
		AnswerNumber: c.Emergency.AnswerNumber, PSAPTimeout: time.Duration(c.Emergency.PSAPTimeout),
		ForgetAfter: time.Duration(c.Calls.ForgetAfter), Routes: map[string][]Target{}}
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
	if c.Emergency.CPC == nil || c.Emergency.OLI == nil {
		return s, errors.New("emergency.cpc and emergency.oli are required")
	}
	s.CPC, s.OLI = *c.Emergency.CPC, *c.Emergency.OLI
	if c.Calls.AdminRelease == nil {
		return s, errors.New("calls.admin_release must be true or false")
	}
	s.AdminRelease = *c.Calls.AdminRelease
	if c.Emergency.MaxRedirects == nil || c.Emergency.Heartbeat == nil {
		return s, errors.New("emergency.max_redirects and emergency.heartbeat are required")
	}
	s.MaxRedirects, s.Heartbeat = *c.Emergency.MaxRedirects, time.Duration(*c.Emergency.Heartbeat)
	l := c.Emergency.LRF
	if l.Enabled == nil {
		return s, errors.New("emergency.lrf.enabled must be true or false")
	}
	s.LRF = LRF{Enabled: *l.Enabled, URI: l.URI, Timeout: time.Duration(l.Timeout)}
	if s.LRF.Enabled {
		if l.LocationByValue == nil {
			return s, errors.New("emergency.lrf.location_by_value must be true or false")
		}
		s.LRF.ByValue = *l.LocationByValue
	}
	a := c.AdditionalData
	if a.Enabled == nil {
		return s, errors.New("additional_data.enabled must be true or false")
	}
	s.AdditionalData = AdditionalData{Enabled: *a.Enabled, Listen: a.Listen, URL: strings.TrimSuffix(a.URL, "/"),
		CertFile: a.CertFile, KeyFile: a.KeyFile, Keep: time.Duration(a.Keep), ProviderName: a.ProviderName,
		ProviderID: a.ProviderID, ProviderIDSeries: a.ProviderIDSeries, ContactURI: a.ContactURI, Languages: a.Languages,
		ServiceType: a.ServiceType, ServiceMobility: a.ServiceMobility, ServiceEnvironment: a.ServiceEnvironment}
	for _, r := range c.Emergency.Routes {
		urn := strings.ToLower(r.URN)
		if _, dup := s.Routes[urn]; dup {
			return s, fmt.Errorf("emergency.routes: %s is listed twice", r.URN)
		}
		var list []Target
		for _, t := range r.Targets {
			list = append(list, Target(t))
		}
		s.Routes[urn] = list
	}
	return s, s.Validate()
}

// ProxyConfig returns the proxy settings. No option tags are supported.
// RFC 5031 — the Request-URI is a service URN, or a sip or tel URI with an
// emergency number.
func (c *Config) ProxyConfig() proxy.Config {
	return proxy.Config{TimerC: time.Duration(c.Transactions.TimerC), Schemes: []string{"sip", "sips", "tel", "urn"}}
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

// Settings are the E-CSCF's own settings.
type Settings struct {
	Addr netip.AddrPort // our SIP address
	Host string         // our name: a Route or Request-URI with it names us
	// Trusted lists the addresses that may send to us: the P-CSCFs, S-CSCFs,
	// application servers and IBCFs that send emergency requests, and the
	// PSAPs, BGCFs and IBCFs that send requests inside the calls.
	Trusted []netip.Prefix
	// IOI names our network in "orig-ioi" and "term-ioi" (TS 24.229 §5.11.2
	// steps 4 and the response rules; TS 32.260).
	IOI string
	// Numbers maps each emergency number to its service URN (TS 24.229
	// §5.11.2: "an emergency number"; TS 22.101 §10.1.1).
	Numbers map[string]string
	// AnswerNumber is the emergency number put in the P-Asserted-Identity of
	// 1xx and 2xx responses to the phone (§5.11.2, NOTE 9).
	AnswerNumber string
	// CPC adds "cpc=emergency", OLI (two digits, or "") "oli", to telephone
	// numbers in P-Asserted-Identity (§5.11.2 step 12, §7.2A.12): national rules.
	CPC bool
	OLI string
	// Routes maps a service URN (lower case) to its PSAPs, in order
	// (§5.11.2 step 6, from local configuration as §5.11.1 allows).
	Routes map[string][]Target
	// PSAPTimeout: a PSAP that has sent no response by then is given up, and
	// the next tried (local policy, after the "operator settable timeout" of
	// §5.11.3).
	PSAPTimeout time.Duration
	// ForgetAfter: call state with no BYE seen is dropped after this.
	ForgetAfter time.Duration
	// AdminRelease lets the API release a call (§5.11.2 step 10).
	AdminRelease bool
	// MaxRedirects: how many times a 3xx from a PSAP is followed (RFC 3261
	// §16.5: a proxy may recurse); 0 passes it back to the phone.
	MaxRedirects int
	// Heartbeat: how often each PSAP route's first hop is sent an OPTIONS
	// (as 911 service providers ask); 0 sends none.
	Heartbeat time.Duration
	// LRF: whether, and how, an LRF is asked first (§5.11.2 step 1D).
	LRF LRF
	// AdditionalData: RFC 7852 blocks offered to the PSAP by reference.
	AdditionalData AdditionalData
	Timers         txn.Timers
	DNSTimeout     time.Duration
}

// LRF is §5.11.3: with Enabled, emergency requests go to the LRF first and
// on to the PSAPs of its 3xx; the routes are then the "default URI value".
type LRF struct {
	Enabled bool
	URI     string        // SIP URI with lr, put in the Route
	Timeout time.Duration // the "operator settable timeout" for its 3xx
	// ByValue is the policy of §5.11.3 f): a location by value in the 3xx
	// Contact replaces the request's body and location header fields.
	ByValue bool
}

// Target is one PSAP (§5.11.2 step 6): a SIP URI, a) — with an IBCF in
// front when IBCF is set, step 8 — or a tel URI behind a BGCF, b).
type Target struct {
	PSAP string
	IBCF string
	// PlainURN sends urn:service:sos as the Request-URI in place of a
	// sub-service (urn:service:sos.fire): some 911 service providers accept
	// only that one.
	PlainURN bool
	Tel      string
	BGCF     string
}

// String names the target in logs and the API.
func (t Target) String() string {
	if t.Tel != "" {
		return t.Tel + " via " + t.BGCF
	}
	if t.IBCF != "" {
		return t.PSAP + " via " + t.IBCF
	}
	return t.PSAP
}

const urnSOS = "urn:service:sos"

// TS 24.229 §7.2A.12.2 — oli-value = 2DIGIT.
var oliValue = regexp.MustCompile(`^[0-9]{2}$`)

// isSOS reports a service URN with the top-level service type "sos"
// (RFC 5031 §3, §4.2). Lower case expected.
func isSOS(urn string) bool {
	return urn == urnSOS || strings.HasPrefix(urn, urnSOS+".") && len(urn) > len(urnSOS)+1
}

// Validate reports every problem at once.
func (s Settings) Validate() error {
	var errs []error
	bad := func(cond bool, text string) {
		if cond {
			errs = append(errs, errors.New(text))
		}
	}
	bad(s.Host == "", "ims.host is required")
	bad(len(s.Trusted) == 0, "ims.trusted must list the P-CSCFs and the PSAPs or gateways")
	bad(s.IOI == "", "ims.ioi is required")
	// Sent as it is: a type 2 IOI (TS 24.229 §7.2A.5.2.1), so a token
	// (RFC 7315 §5.6 gen-value).
	bad(s.IOI != "" && !sip.IsToken(s.IOI), "ims.ioi must be a token, such as a domain name")
	for n, u := range s.Numbers {
		bad(n == "" || strings.Trim(n, "0123456789*#") != "", "emergency.numbers: "+n+" is not a number")
		bad(!isSOS(strings.ToLower(u)), "emergency.numbers: "+u+" is not an emergency service URN (urn:service:sos...)")
	}
	bad(s.AnswerNumber == "" || strings.Trim(s.AnswerNumber, "0123456789") != "", "emergency.answer_number must be digits")
	bad(s.OLI != "" && !oliValue.MatchString(s.OLI), "emergency.oli must be empty or two digits")
	bad(s.Routes[urnSOS] == nil, "emergency.routes needs urn:service:sos: other URNs without a route use it")
	for urn, list := range s.Routes {
		bad(!isSOS(urn), "emergency.routes: "+urn+" is not an emergency service URN")
		bad(len(list) == 0, "emergency.routes: "+urn+" has no targets")
		for _, t := range list {
			if err := t.validate(); err != nil {
				errs = append(errs, fmt.Errorf("emergency.routes %s: %w", urn, err))
			}
		}
	}
	// Longer than timer B (RFC 3261 §17.1.1.2: 64*T1) would never fire.
	bad(s.PSAPTimeout <= 0 || s.PSAPTimeout >= 64*s.Timers.T1, "emergency.psap_timeout must be positive and less than 64 times transactions.t1")
	bad(s.ForgetAfter <= 0, "calls.forget_after must be positive")
	bad(s.MaxRedirects < 0 || s.MaxRedirects > 10, "emergency.max_redirects must be 0 to 10")
	bad(s.Heartbeat < 0, "emergency.heartbeat must be 0s or positive")
	if s.LRF.Enabled {
		bad(!looseSIP(s.LRF.URI), "emergency.lrf.uri must be a sip: URI with lr")
		bad(s.LRF.Timeout <= 0 || s.LRF.Timeout >= 64*s.Timers.T1, "emergency.lrf.timeout must be positive and less than 64 times transactions.t1")
	}
	if err := s.AdditionalData.validate(); err != nil {
		errs = append(errs, err)
	}
	if err := s.Timers.Validate(); err != nil {
		errs = append(errs, fmt.Errorf("transactions: %w", err))
	}
	bad(s.DNSTimeout <= 0, "ims.dns_timeout must be positive")
	return errors.Join(errs...)
}

// looseSIP checks a SIP URI used as a Route entry: loose routing (RFC 3261
// §16.12), so the Request-URI stays as it is.
func looseSIP(v string) bool {
	u, err := sip.ParseURI(v)
	_, lr := u.Params.Get("lr")
	return err == nil && u.IsSIP() && u.Host != "" && lr
}

func (t Target) validate() error {
	switch {
	case t.PSAP != "" && t.Tel != "":
		return errors.New("a target has psap or tel, not both")
	case t.PSAP != "":
		if !looseSIP(t.PSAP) {
			return fmt.Errorf("psap %q must be a sip: URI with lr", t.PSAP)
		}
		if t.BGCF != "" {
			return errors.New("bgcf goes with tel, not psap")
		}
		if t.IBCF != "" && !looseSIP(t.IBCF) {
			return fmt.Errorf("ibcf %q must be a sip: URI with lr", t.IBCF)
		}
	case t.Tel != "":
		// §5.11.2 step 6 b) — "a PSAP URI in tel URI format".
		if u, err := sip.ParseURI(t.Tel); err != nil || u.Scheme != "tel" {
			return fmt.Errorf("tel %q must be a tel: URI", t.Tel)
		}
		if !looseSIP(t.BGCF) {
			return fmt.Errorf("bgcf %q must be a sip: URI with lr", t.BGCF)
		}
		if t.IBCF != "" || t.PlainURN {
			return errors.New("ibcf and plain_urn go with psap, not tel")
		}
	default:
		return errors.New("a target needs psap or tel")
	}
	return nil
}
