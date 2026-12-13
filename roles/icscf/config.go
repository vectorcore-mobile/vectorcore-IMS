package icscf

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"time"

	"vectorcore-ims/internal/config"
	"vectorcore-ims/internal/cx"
	"vectorcore-ims/internal/diameter"
	"vectorcore-ims/internal/proxy"
	"vectorcore-ims/internal/resolve"
	"vectorcore-ims/internal/sip"
	"vectorcore-ims/internal/txn"
)

// RestartPaths are the settings put in use only at start (the rest apply when
// the file is saved or re-read).
var RestartPaths = append(slices.Clone(config.CommonRestart), "ims.host", "ims.dns_server", "ims.dns_timeout", "cx")

// productName is the Diameter Product-Name.
const productName = "VectorCore I-CSCF"

// Config is the I-CSCF configuration file. Every field is required.
type Config struct {
	Log             config.Log          `yaml:"log"`
	ShutdownTimeout config.Duration     `yaml:"shutdown_timeout"`
	SIP             config.SIP          `yaml:"sip"`
	Transactions    config.Transactions `yaml:"transactions"`
	IMS             struct {
		Host    string        `yaml:"host"`
		Trusted []string      `yaml:"trusted"`
		SCSCF   []SCSCFConfig `yaml:"scscf"`
		// Restoration says whether we support S-CSCF restoration procedures
		// (TS 24.229 §5.3.1.3, TS 23.380).
		Restoration *bool `yaml:"scscf_restoration"`
		// RegisterTimeout is how long an S-CSCF has to answer a REGISTER
		// before the next one is tried (TS 24.229 §5.3.1.3 NOTE 2).
		RegisterTimeout config.Duration `yaml:"scscf_register_timeout"`
		// Transit is where a tel URI goes when the HSS does not know the
		// user (TS 24.229 §5.3.2.1): normally the BGCF. Empty: 404.
		Transit string `yaml:"transit_route"`
		// PSISubdomains are routed straight to the AS hosting the PSI
		// (TS 24.229 §5.3.2.1 step 3).
		PSISubdomains []string `yaml:"psi_subdomains"`
		// IOI names our network in type 3 IOIs towards an AS.
		IOI        string          `yaml:"ioi"`
		DNSServer  string          `yaml:"dns_server"`
		DNSTimeout config.Duration `yaml:"dns_timeout"`
	} `yaml:"ims"`
	Cx struct {
		AnswerTimeout config.Duration `yaml:"answer_timeout"`
	} `yaml:"cx"`
	Diameter config.Diameter `yaml:"diameter"`
	API      config.API      `yaml:"api"`
}

// SCSCFConfig is one S-CSCF the I-CSCF may choose.
type SCSCFConfig struct {
	URI          string   `yaml:"uri"`
	Capabilities []uint32 `yaml:"capabilities"`
}

// Settings returns the I-CSCF settings, or an error for a bad value.
func (c *Config) Settings() (Settings, error) {
	s := Settings{Host: c.IMS.Host, Timers: c.Transactions.Timers(), DNSTimeout: time.Duration(c.IMS.DNSTimeout),
		RegisterTimeout: time.Duration(c.IMS.RegisterTimeout), Transit: c.IMS.Transit, IOI: c.IMS.IOI}
	for _, d := range c.IMS.PSISubdomains {
		s.PSISubdomains = append(s.PSISubdomains, strings.ToLower(strings.TrimSpace(d)))
	}
	var err error
	if s.Addr, err = netip.ParseAddrPort(c.SIP.Listen); err != nil {
		return s, fmt.Errorf("sip.listen: %w", err)
	}
	for _, v := range c.IMS.Trusted {
		p, err := parseTrusted(v)
		if err != nil {
			return s, fmt.Errorf("ims.trusted: %w", err)
		}
		s.Trusted = append(s.Trusted, p)
	}
	if c.IMS.Restoration == nil {
		return s, errors.New("ims.scscf_restoration must be true or false")
	}
	s.Restoration = *c.IMS.Restoration
	for _, x := range c.IMS.SCSCF {
		s.SCSCF = append(s.SCSCF, SCSCF{URI: x.URI, Capabilities: x.Capabilities})
	}
	return s, s.Validate()
}

// ApplyConfig puts the settings of a re-read file in use.
func (i *ICSCF) ApplyConfig(c *Config) error {
	set, err := c.Settings()
	if err != nil {
		return err
	}
	return i.Apply(set)
}

// CxConfig returns the Cx client settings.
func (c *Config) CxConfig() cx.Config {
	return cx.Config{LocalFQDN: c.Diameter.LocalFQDN, LocalRealm: c.Diameter.LocalRealm,
		DestinationRealm: c.Diameter.DestinationRealm, AnswerTimeout: time.Duration(c.Cx.AnswerTimeout)}
}

// NewDiameter returns the Cx client and its connections. TS 29.229 §5.1 — Cx.
func (c *Config) NewDiameter(log *slog.Logger) (*cx.Client, *diameter.Pool, error) {
	client, err := cx.New(c.CxConfig(), log)
	if err != nil {
		return nil, nil, err
	}
	// The I-CSCF serves no Cx requests; with no handler the peer answers
	// DIAMETER_UNABLE_TO_COMPLY (RFC 6733 §7.1.5).
	pool, err := c.Diameter.NewPool(productName, []uint32{cx.AppID}, nil, log)
	if err != nil {
		return nil, nil, err
	}
	client.Attach(pool)
	return client, pool, nil
}

// ProxyConfig returns the proxy settings. No option tags are supported.
func (c *Config) ProxyConfig() proxy.Config {
	return proxy.Config{TimerC: time.Duration(c.Transactions.TimerC), Schemes: []string{"sip", "tel"}}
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
	// A REGISTER waits for the HSS; the P-CSCF gives up after 64*T1
	// (RFC 3261 §17.1.2.2 timer F).
	if c.Cx.AnswerTimeout <= 0 || c.Cx.AnswerTimeout >= 64*c.Transactions.T1 {
		errs = append(errs, errors.New("cx.answer_timeout must be positive and less than 64 times transactions.t1"))
	}
	if _, _, err := c.NewDiameter(slog.New(slog.DiscardHandler)); err != nil {
		errs = append(errs, fmt.Errorf("diameter: %w", err))
	}
	return errors.Join(errs...)
}

// Settings are the I-CSCF's own settings.
type Settings struct {
	Addr netip.AddrPort // our SIP address
	Host string         // our name: a Route or Request-URI with it names us
	// Trusted lists the addresses inside our trust domain (TS 24.229 §5.3.1.2,
	// §5.3.2.1, TS 33.210): P-CSCFs, S-CSCFs and other core servers.
	// Each entry is an address range; a single address is a full-length one.
	Trusted []netip.Prefix
	SCSCF   []SCSCF // in order of preference
	// Restoration: we support S-CSCF restoration procedures (TS 24.229 §5.3.1.3).
	Restoration bool
	// RegisterTimeout: an S-CSCF that has not answered a REGISTER by then is
	// given up, and the next one tried (TS 24.229 §5.3.1.3 NOTE 2 allows a
	// local timer shorter than the transaction's).
	RegisterTimeout time.Duration
	// Transit: a SIP URI, or empty. TS 24.229 §5.3.2.1 — for a tel URI the
	// HSS does not know, "a local configuration option that indicates whether
	// or not request routeing is to be attempted", and if so option 1),
	// "forward the request to the transit functionality". Empty: not attempted.
	Transit string
	// PSISubdomains: TS 24.229 §5.3.2.1 step 3, TS 23.228 §5.4.12.3 b) — a
	// Request-URI whose domain is one of these is not looked up in the HSS:
	// it is resolved "by an internal DNS mechanism" (our DNS server, RFC 3263)
	// and the request goes straight to the AS hosting the PSI. Lower case.
	PSISubdomains []string
	// IOI names our network in the type 3 "orig-ioi" of a request sent to an
	// AS hosting a PSI (TS 24.229 §5.3.2.1, §4.5.4), and in the type 3
	// "term-ioi" of a response to an AS's "orig" request (§5.3.2.1A). Empty:
	// none is added (received IOIs are still removed from PSI requests).
	IOI        string
	Timers     txn.Timers
	DNSTimeout time.Duration
}

// SCSCF is one S-CSCF and the capabilities it has (TS 29.228 §6.7: their
// meaning is the operator's).
type SCSCF struct {
	URI          string
	Capabilities []uint32
}

// Validate reports every problem at once.
func (s Settings) Validate() error {
	var errs []error
	if s.Host == "" {
		errs = append(errs, errors.New("ims.host is required"))
	}
	if len(s.Trusted) == 0 {
		errs = append(errs, errors.New("ims.trusted must list the P-CSCFs and core servers"))
	}
	if len(s.SCSCF) == 0 {
		errs = append(errs, errors.New("ims.scscf must list at least one S-CSCF"))
	}
	for _, x := range s.SCSCF {
		if u, err := sip.ParseURI(x.URI); err != nil || u.Scheme != "sip" {
			errs = append(errs, fmt.Errorf("ims.scscf: %q is not a sip URI", x.URI))
		}
	}
	if s.Transit != "" {
		if u, err := sip.ParseURI(s.Transit); err != nil || u.Scheme != "sip" {
			errs = append(errs, fmt.Errorf("ims.transit_route: %q is not a sip URI", s.Transit))
		}
	}
	for _, d := range s.PSISubdomains {
		if d == "" || strings.ContainsAny(d, ":;@/ ") {
			errs = append(errs, fmt.Errorf("ims.psi_subdomains: %q is not a domain name", d))
		}
	}
	if s.IOI != "" && !sip.IsToken(s.IOI) {
		// TS 24.229 §7.2A.5.2.1 — the value follows the "Type 3" prefix in a
		// quoted string; a token keeps it simple and matches the S-CSCF.
		errs = append(errs, errors.New("ims.ioi must be a token, such as a domain name"))
	}
	if err := s.Timers.Validate(); err != nil {
		errs = append(errs, fmt.Errorf("transactions: %w", err))
	}
	if s.DNSTimeout <= 0 {
		errs = append(errs, errors.New("ims.dns_timeout must be positive"))
	}
	// Longer than timer F (RFC 3261 §17.1.2.2: 64*T1) would never fire.
	if s.RegisterTimeout <= 0 || s.RegisterTimeout >= 64*s.Timers.T1 {
		errs = append(errs, errors.New("ims.scscf_register_timeout must be positive and less than 64 times transactions.t1"))
	}
	return errors.Join(errs...)
}

// parseTrusted reads one ims.trusted entry (config.ParsePrefix).
func parseTrusted(v string) (netip.Prefix, error) { return config.ParsePrefix(v) }
