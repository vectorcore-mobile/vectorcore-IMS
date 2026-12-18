package scscf

import (
	"cmp"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"time"

	"vectorcore-ims/internal/config"
	"vectorcore-ims/internal/cx"
	"vectorcore-ims/internal/diameter"
	"vectorcore-ims/internal/resolve"
)

// productName is the Diameter Product-Name.
const productName = "VectorCore S-CSCF"

// Config is the S-CSCF configuration file. Every field is required.
type Config struct {
	Log             config.Log          `yaml:"log"`
	ShutdownTimeout config.Duration     `yaml:"shutdown_timeout"`
	SIP             config.SIP          `yaml:"sip"`
	Transactions    config.Transactions `yaml:"transactions"`
	IMS             struct {
		Name       string          `yaml:"name"`
		Realm      string          `yaml:"realm"`
		IOI        string          `yaml:"ioi"`
		DNSServer  string          `yaml:"dns_server"`
		DNSTimeout config.Duration `yaml:"dns_timeout"`
		Trusted    []string        `yaml:"trusted"`
	} `yaml:"ims"`
	Routing  RoutingConfig `yaml:"routing"`
	RegEvent struct {
		MaxExpires config.Duration `yaml:"max_expires"`
	} `yaml:"reg_event"`
	ISC struct {
		TrustDomain      *bool           `yaml:"trust_domain"`
		ResponseTimeout  config.Duration `yaml:"as_response_timeout"`
		RecordRoute      *bool           `yaml:"record_route"`
		ServedUserParams *bool           `yaml:"served_user_params"`
	} `yaml:"isc"`
	Registration struct {
		MinExpires       config.Duration `yaml:"min_expires"`
		MaxExpires       config.Duration `yaml:"max_expires"`
		DefaultExpires   config.Duration `yaml:"default_expires"`
		AuthWait         config.Duration `yaml:"auth_wait"`
		UnregisteredKeep config.Duration `yaml:"unregistered_keep"`
		AdminDeregister  *bool           `yaml:"admin_deregister"`
		// AKAVersion may be left out: v1 (operator decision 2026-12-18).
		AKAVersion string `yaml:"aka_version" enum:"v1,v2,both"`
		// ReregistrationSAR may be left out: true (operator decision 2026-12-18).
		ReregistrationSAR *bool `yaml:"reregistration_sar"`
		// SCSCFRestoration may be left out: as ReregistrationSAR, which it needs.
		SCSCFRestoration *bool `yaml:"scscf_restoration"`
		// RestoredExpires may be left out: 10 minutes, or min_expires if longer.
		RestoredExpires config.Duration `yaml:"restored_expires"`
	} `yaml:"registration"`
	Cx struct {
		AnswerTimeout config.Duration `yaml:"answer_timeout"`
	} `yaml:"cx"`
	Restoration struct {
		Method      string          `yaml:"method" enum:"none,hss,pcrf"`
		Timeout     config.Duration `yaml:"pcscf_timeout"`
		Alternative string          `yaml:"alternative_pcscf"`
	} `yaml:"restoration"`
	Diameter config.Diameter `yaml:"diameter"`
	API      config.API      `yaml:"api"`
}

// RestartPaths are the settings put in use only at start (the rest apply when
// the file is saved or re-read): our name and realm, DNS, Cx and P-CSCF
// restoration.
var RestartPaths = append(slices.Clone(config.CommonRestart), "ims.name", "ims.realm", "ims.dns_server",
	"ims.dns_timeout", "cx", "restoration")

// ApplyConfig puts the settings of a re-read file in use.
func (s *SCSCF) ApplyConfig(c *Config) error {
	set, err := c.Settings()
	if err != nil {
		return err
	}
	return s.Apply(set)
}

// Settings returns the S-CSCF settings, or an error for a bad value.
func (c *Config) Settings() (Settings, error) {
	r := c.Registration
	s := Settings{Name: c.IMS.Name, Realm: c.IMS.Realm, IOI: c.IMS.IOI, MinExpires: time.Duration(r.MinExpires),
		MaxExpires: time.Duration(r.MaxExpires), DefaultExpires: time.Duration(r.DefaultExpires), AuthWait: time.Duration(r.AuthWait), UnregisteredKeep: time.Duration(r.UnregisteredKeep),
		Timers: c.Transactions.Timers(), DNSTimeout: time.Duration(c.IMS.DNSTimeout),
		RegEventMaxExpires: time.Duration(c.RegEvent.MaxExpires), TimerC: time.Duration(c.Transactions.TimerC)}
	for _, v := range c.IMS.Trusted {
		p, err := config.ParsePrefix(v)
		if err != nil {
			return s, fmt.Errorf("ims.trusted: %w", err)
		}
		s.Trusted = append(s.Trusted, p)
	}
	var err error
	if s.Routing, err = c.Routing.Settings(); err != nil {
		return s, err
	}
	if c.ISC.TrustDomain == nil {
		return s, errors.New("isc.trust_domain is required")
	}
	s.TrustAS = *c.ISC.TrustDomain
	s.ASWait = time.Duration(c.ISC.ResponseTimeout)
	if c.ISC.RecordRoute == nil {
		return s, errors.New("isc.record_route is required")
	}
	s.RecordRouteAS = *c.ISC.RecordRoute
	if c.ISC.ServedUserParams == nil {
		return s, errors.New("isc.served_user_params is required")
	}
	s.ServedUserParams = *c.ISC.ServedUserParams
	if r.AdminDeregister == nil {
		return s, errors.New("registration.admin_deregister is required")
	}
	s.AdminDeregister = *r.AdminDeregister
	s.AKAVersion = cmp.Or(r.AKAVersion, AKAVersion1)
	s.ReregistrationSAR = r.ReregistrationSAR == nil || *r.ReregistrationSAR
	s.SCSCFRestoration = s.ReregistrationSAR
	if r.SCSCFRestoration != nil {
		s.SCSCFRestoration = *r.SCSCFRestoration
	}
	s.RestoredExpires = cmp.Or(time.Duration(r.RestoredExpires), max(10*time.Minute, s.MinExpires))
	s.Restoration = Restoration{Method: c.Restoration.Method, Wait: time.Duration(c.Restoration.Timeout),
		Alternative: c.Restoration.Alternative}
	if s.Addr, err = netip.ParseAddrPort(c.SIP.Listen); err != nil {
		return s, fmt.Errorf("sip.listen: %w", err)
	}
	return s, s.Validate()
}

// Resolver returns the DNS client.
func (c *Config) Resolver() resolve.DNS {
	return resolve.NewClient(c.IMS.DNSServer, time.Duration(c.IMS.DNSTimeout))
}

// CxConfig returns the Cx client settings.
func (c *Config) CxConfig() cx.Config {
	return cx.Config{LocalFQDN: c.Diameter.LocalFQDN, LocalRealm: c.Diameter.LocalRealm,
		DestinationRealm: c.Diameter.DestinationRealm, AnswerTimeout: time.Duration(c.Cx.AnswerTimeout)}
}

// NewDiameter returns the Cx client and its connections. TS 29.229 §5.1 — Cx.
// The HSS's requests (RTR, PPR) reach the client's Handle; Serve names the
// S-CSCF that handles them.
func (c *Config) NewDiameter(log *slog.Logger) (*cx.Client, *diameter.Pool, error) {
	client, err := cx.New(c.CxConfig(), log)
	if err != nil {
		return nil, nil, err
	}
	pool, err := c.Diameter.NewPool(productName, []uint32{cx.AppID}, client.Handle, log)
	if err != nil {
		return nil, nil, err
	}
	client.Attach(pool)
	return client, pool, nil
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
	// (RFC 3261 §17.1.2.2 timer F). A challenge takes an MAR, a registration an SAR.
	if c.Cx.AnswerTimeout <= 0 || c.Cx.AnswerTimeout >= 64*c.Transactions.T1 {
		errs = append(errs, errors.New("cx.answer_timeout must be positive and less than 64 times transactions.t1"))
	}
	if _, _, err := c.NewDiameter(slog.New(slog.DiscardHandler)); err != nil {
		errs = append(errs, fmt.Errorf("diameter: %w", err))
	}
	return errors.Join(errs...)
}
