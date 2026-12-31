// Package pcscf holds P-CSCF behaviour and configuration.
package pcscf

import (
	"cmp"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"

	"vectorcore-ims/internal/config"
	"vectorcore-ims/internal/diameter"
	"vectorcore-ims/internal/flood"
	"vectorcore-ims/internal/mgmt"
	"vectorcore-ims/internal/n5"
	"vectorcore-ims/internal/proxy"
	"vectorcore-ims/internal/resolve"
	"vectorcore-ims/internal/rtpengine"
	"vectorcore-ims/internal/rx"
	"vectorcore-ims/internal/sbi"
	"vectorcore-ims/internal/secagree"
	"vectorcore-ims/internal/transport"
	"vectorcore-ims/internal/txn"
)

// Config is the P-CSCF configuration file. Every field is required, except that
// only one of ims.icscf_uri and ims.icscf is set, that ims.scscf_* may be left
// out, and that diameter and the rest of rx, n5, rtpengine and ipsec are not
// read when they are off.
type Config struct {
	Log             config.Log          `yaml:"log"`
	ShutdownTimeout config.Duration     `yaml:"shutdown_timeout"`
	SIP             config.SIP          `yaml:"sip"`
	Transactions    config.Transactions `yaml:"transactions"`
	IMS             struct {
		Host           string          `yaml:"host"`
		VisitedNetwork string          `yaml:"visited_network"`
		IOI            string          `yaml:"ioi"`
		ICSCFURI       string          `yaml:"icscf_uri"`
		ICSCF          []string        `yaml:"icscf"`
		Core           []string        `yaml:"core"`
		RouteMismatch  string          `yaml:"route_mismatch" enum:"reject,replace"`
		DNSServer      string          `yaml:"dns_server"`
		DNSTimeout     config.Duration `yaml:"dns_timeout"`
		// These three may be left out: true, 4s and a short English text.
		SCSCFRestoration       *bool           `yaml:"scscf_restoration"`
		SCSCFTimeout           config.Duration `yaml:"scscf_timeout"`
		SCSCFRestorationReason string          `yaml:"scscf_restoration_reason"`
	} `yaml:"ims"`
	// When IPsec is off, a phone that demands sec-agree gets 420 and may register
	// without it (RFC 3261 §16.3 item 5).
	IPsec struct {
		Enabled      *bool           `yaml:"enabled"`
		ServerPort   uint16          `yaml:"server_port"`
		ClientPorts  []uint16        `yaml:"client_ports"`
		Suites       []string        `yaml:"suites" enum:"null/aes-gcm,hmac-sha-1-96/aes-cbc,aes-gmac/null,hmac-sha-1-96/null"`
		SPIMin       uint32          `yaml:"spi_min"`
		SPIMax       uint32          `yaml:"spi_max"`
		RegAwaitAuth config.Duration `yaml:"reg_await_auth"`
		T1           config.Duration `yaml:"t1"`
		T2           config.Duration `yaml:"t2"`
		T4           config.Duration `yaml:"t4"`
		TimerD       config.Duration `yaml:"timer_d"`
	} `yaml:"ipsec"`
	Rx struct {
		Enabled       *bool            `yaml:"enabled"`
		AnswerTimeout config.Duration  `yaml:"answer_timeout"`
		NoAnswer      string           `yaml:"no_answer" enum:"continue,reject"`
		ReleaseWait   *config.Duration `yaml:"release_wait"`
		Registration  *bool            `yaml:"registration"`
		RetryInterval config.Duration  `yaml:"retry_interval"`
		RetryFor      *config.Duration `yaml:"retry_for"`
		Restoration   *bool            `yaml:"restoration"`
		APN           string           `yaml:"apn"`
	} `yaml:"rx"`
	// N5 (TS 29.514) for phones on 5G; with Rx also on, the access type of a
	// phone's REGISTER picks one (useN5).
	N5 struct {
		Enabled       *bool            `yaml:"enabled"`
		PCF           string           `yaml:"pcf"`
		SCP           string           `yaml:"scp"`
		TLSCAFile     string           `yaml:"tls_ca_file"`
		TLSCertFile   string           `yaml:"tls_cert_file"`
		TLSKeyFile    string           `yaml:"tls_key_file"`
		NFType        string           `yaml:"nf_type" enum:"PCSCF,AF"`
		Listen        string           `yaml:"listen"`
		NotifyURI     string           `yaml:"notify_uri"`
		DNN           *string          `yaml:"dnn"`
		AnswerTimeout config.Duration  `yaml:"answer_timeout"`
		NoAnswer      string           `yaml:"no_answer" enum:"continue,reject"`
		ReleaseWait   *config.Duration `yaml:"release_wait"`
		Registration  *bool            `yaml:"registration"`
		RetryInterval config.Duration  `yaml:"retry_interval"`
		RetryFor      *config.Duration `yaml:"retry_for"`
	} `yaml:"n5"`
	RTPEngine struct {
		Enabled      *bool           `yaml:"enabled"`
		Servers      []string        `yaml:"servers"`
		Timeout      config.Duration `yaml:"timeout"`
		Retransmit   config.Duration `yaml:"retransmit"`
		PingInterval config.Duration `yaml:"ping_interval"`
		NoAnswer     string          `yaml:"no_answer" enum:"continue,reject"`
		Transcoding  *bool           `yaml:"transcoding"`
		Codecs       []string        `yaml:"codecs"`
	} `yaml:"rtpengine"`
	NAT struct {
		KeepaliveUDP config.Duration `yaml:"keepalive_udp"`
		KeepaliveTCP config.Duration `yaml:"keepalive_tcp"`
	} `yaml:"nat"`
	Flood struct {
		Enabled *bool           `yaml:"enabled"`
		Window  config.Duration `yaml:"window"`
		Limit   int             `yaml:"limit"`
		Ban     config.Duration `yaml:"ban"`
	} `yaml:"flood"`
	// TS 24.229 §5.2.7.2, §5.2.7.3 — calls are refreshed (RFC 4028), so that a
	// call whose BYE never came is not held for good.
	SessionTimer struct {
		Enabled  *bool           `yaml:"enabled"`
		Interval config.Duration `yaml:"interval"`
	} `yaml:"session_timer"`
	Emergency struct {
		Enabled          *bool             `yaml:"enabled"`
		Unregistered     *bool             `yaml:"unregistered"`
		GuestCallLimit   config.Duration   `yaml:"guest_call_limit"`
		Numbers          map[string]string `yaml:"numbers"`
		URNs             []string          `yaml:"urns"`
		ECSCF            []string          `yaml:"ecscf"`
		ResourcePriority *string           `yaml:"resource_priority" enum:",esnet.0,esnet.1,esnet.2,esnet.3,esnet.4"`
		RxNoAnswer       string            `yaml:"rx_no_answer" enum:"reject,continue"`
		N5NoAnswer       string            `yaml:"n5_no_answer" enum:",reject,continue"`
		Reject           struct {
			Reason  string  `yaml:"reason"`
			Action  *string `yaml:"action" enum:",emergency-registration"`
			Contact *bool   `yaml:"contact"`
		} `yaml:"reject"`
	} `yaml:"emergency"`
	Diameter config.Diameter `yaml:"diameter"`
	API      config.API      `yaml:"api"`
}

// RestartPaths are the settings put in use only at start (the rest apply when
// the file is saved or re-read): our name, DNS, IPsec, the Rx client and
// registration watching, and the rtpengine connection and codecs.
var RestartPaths = append(slices.Clone(config.CommonRestart), "ims.host", "ims.dns_server", "ims.dns_timeout", "ipsec",
	"rx.enabled", "rx.answer_timeout", "rx.registration", "rx.retry_interval", "rx.retry_for", "rx.restoration", "rx.apn",
	"n5.enabled", "n5.pcf", "n5.scp", "n5.tls_ca_file", "n5.tls_cert_file", "n5.tls_key_file", "n5.nf_type", "n5.listen", "n5.notify_uri", "n5.dnn", "n5.answer_timeout",
	"n5.registration", "n5.retry_interval", "n5.retry_for",
	"rtpengine.enabled", "rtpengine.servers", "rtpengine.timeout", "rtpengine.retransmit", "rtpengine.ping_interval",
	"rtpengine.transcoding", "rtpengine.codecs")

// ApplyConfig puts the settings of a re-read file in use.
func (p *PCSCF) ApplyConfig(c *Config) error {
	set, err := c.Settings()
	if err != nil {
		return err
	}
	return p.Apply(set)
}

// DiameterPeer is one DRA or PCRF to connect to.
type DiameterPeer = config.DiameterPeer

// IPsecEnabled reports whether IPsec is on, for a validated Config.
func (c *Config) IPsecEnabled() bool { return c.IPsec.Enabled != nil && *c.IPsec.Enabled }

// IPsecSettings returns the IPsec settings.
func (c *Config) IPsecSettings() IPsecSettings {
	x := c.IPsec
	s := IPsecSettings{ServerPort: x.ServerPort, ClientPorts: x.ClientPorts, SPIMin: x.SPIMin, SPIMax: x.SPIMax,
		AwaitAuth: time.Duration(x.RegAwaitAuth),
		Timers:    txn.Timers{T1: time.Duration(x.T1), T2: time.Duration(x.T2), T4: time.Duration(x.T4), D: time.Duration(x.TimerD)}}
	for _, v := range x.Suites {
		alg, ealg, _ := strings.Cut(v, "/")
		s.Suites = append(s.Suites, secagree.Suite{Alg: alg, EAlg: ealg})
	}
	return s
}

// RxEnabled reports whether Rx is on, for a validated Config.
func (c *Config) RxEnabled() bool { return c.Rx.Enabled != nil && *c.Rx.Enabled }

// RxConfig returns the Rx settings.
func (c *Config) RxConfig() rx.Config {
	d := c.Diameter
	rc := rx.Config{LocalFQDN: d.LocalFQDN, LocalRealm: d.LocalRealm, DestinationRealm: d.DestinationRealm,
		AnswerTimeout: time.Duration(c.Rx.AnswerTimeout), RetryInterval: time.Duration(c.Rx.RetryInterval)}
	if c.Rx.RetryFor != nil {
		rc.RetryFor = time.Duration(*c.Rx.RetryFor)
	}
	return rc
}

// N5Enabled reports whether N5 is on, for a validated Config.
func (c *Config) N5Enabled() bool { return c.N5.Enabled != nil && *c.N5.Enabled }

// SBIConfig returns the settings of the HTTP/2 client towards the PCF or SCP.
func (c *Config) SBIConfig(version string) sbi.Config {
	return sbi.Config{SCP: c.N5.SCP, NFType: c.N5.NFType, Name: "VectorCore-P-CSCF-" + version,
		Timeout: time.Duration(c.N5.AnswerTimeout), MaxBody: maxSBIBody,
		CAFile: c.N5.TLSCAFile, CertFile: c.N5.TLSCertFile, KeyFile: c.N5.TLSKeyFile}
}

// maxSBIBody is the largest answer read from a PCF. An AppSessionContext with
// a few media components is a few kB; TS 29.500 sets no limit.
const maxSBIBody = 1 << 20

// N5Config returns the N5 settings.
func (c *Config) N5Config() n5.Config {
	x := c.N5
	out := n5.Config{PCF: x.PCF, NotifyBase: x.NotifyURI, AnswerTimeout: time.Duration(x.AnswerTimeout), RetryInterval: time.Duration(x.RetryInterval)}
	if x.DNN != nil {
		out.DNN = *x.DNN
	}
	if x.RetryFor != nil {
		out.RetryFor = time.Duration(*x.RetryFor)
	}
	return out
}

// NewN5 creates the N5 client and its HTTP/2 client. Nothing is sent yet.
func (c *Config) NewN5(version string, log *slog.Logger) (*n5.Client, error) {
	s, err := sbi.New(c.SBIConfig(version))
	if err != nil {
		return nil, err
	}
	if f := c.N5.TLSKeyFile; f != "" {
		if mode, exposed := sbi.KeyFileExposed(f); exposed {
			log.Warn("n5.tls_key_file can be read by other users", "file", f, "mode", mode.String())
		}
	}
	return n5.New(c.N5Config(), s, log)
}

// ServeN5 answers the PCF's callbacks on n5.listen, over TLS when
// n5.notify_uri is https.
//
// TS 33.501 §13.1.0 — the caller's certificate says who it is: the PCF, or
// with indirect communication the SCP in between (§13.3.2.2).
func (c *Config) ServeN5(h http.Handler, log *slog.Logger) (*http.Server, error) {
	tc, err := c.n5ServerTLS()
	if err != nil {
		return nil, err
	}
	if tc != nil {
		h = sbi.RequireNFType(h, log, "PCF", "SCP")
	}
	return sbi.Serve(c.N5.Listen, h, tc, time.Duration(c.N5.AnswerTimeout), log)
}

// n5ServerTLS returns the TLS setup of the callback server, nil for none.
func (c *Config) n5ServerTLS() (*tls.Config, error) {
	u, err := url.Parse(c.N5.NotifyURI)
	if err != nil || u.Scheme != "https" {
		return nil, err
	}
	return sbi.ServerTLS(c.N5.TLSCertFile, c.N5.TLSKeyFile, c.N5.TLSCAFile, u.Hostname())
}

// PeerConfigs returns the Diameter peers, in order of preference.
func (c *Config) PeerConfigs() []diameter.Config {
	return c.Diameter.PeerConfigs(productName, []uint32{rx.AppID}) // TS 29.214 §5.2
}

// RTPEngineEnabled reports whether rtpengine is on, for a validated Config.
func (c *Config) RTPEngineEnabled() bool { return c.RTPEngine.Enabled != nil && *c.RTPEngine.Enabled }

// RTPEngineConfig returns the rtpengine settings, or an error for a bad address.
func (c *Config) RTPEngineConfig() (rtpengine.Config, error) {
	x := c.RTPEngine
	out := rtpengine.Config{Timeout: time.Duration(x.Timeout), Retransmit: time.Duration(x.Retransmit), PingInterval: time.Duration(x.PingInterval)}
	if x.Transcoding != nil && *x.Transcoding {
		out.Codecs = x.Codecs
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

// NewDiameter creates the Rx client and its peers. Nothing connects yet.
func (c *Config) NewDiameter(log *slog.Logger) (*rx.Client, *diameter.Pool, error) {
	client, err := rx.New(c.RxConfig(), log)
	if err != nil {
		return nil, nil, err
	}
	pool, err := c.Diameter.NewPool(productName, []uint32{rx.AppID}, client.Handle, log) // TS 29.214 §5.2
	if err != nil {
		return nil, nil, err
	}
	client.Attach(pool)
	return client, pool, nil
}

// SIPAddr returns the SIP listen address of a validated Config.
func (c *Config) SIPAddr() netip.AddrPort { return c.SIP.Addr() }

// SIPLimits returns the SIP limits.
func (c *Config) SIPLimits() transport.Limits { return c.SIP.Limits() }

// Timers returns the transaction timers.
func (c *Config) Timers() txn.Timers { return c.Transactions.Timers() }

// ProxyConfig returns the proxy settings. Without IPsec no option tags are
// supported: a phone that demands sec-agree gets 420 (RFC 3261 §16.3 item 5).
func (c *Config) ProxyConfig() proxy.Config {
	// "urn": emergency service URNs (RFC 5031, TS 24.229 §5.2.10).
	pc := proxy.Config{TimerC: time.Duration(c.Transactions.TimerC), Schemes: []string{"sip", "tel", "urn"}}
	if c.IPsecEnabled() {
		pc.Supported = []string{"sec-agree"}
	}
	return pc
}

// Settings returns the P-CSCF settings, or an error for a bad value.
func (c *Config) Settings() (Settings, error) {
	s := Settings{Host: c.IMS.Host, VisitedNetwork: c.IMS.VisitedNetwork, IOI: c.IMS.IOI, ICSCFURI: c.IMS.ICSCFURI,
		RouteMismatch: c.IMS.RouteMismatch, RxNoAnswer: c.Rx.NoAnswer, RelayNoAnswer: c.RTPEngine.NoAnswer, Timers: c.Timers(), DNSTimeout: time.Duration(c.IMS.DNSTimeout)}
	if t := c.RTPEngine.Transcoding; c.RTPEngineEnabled() && t != nil && *t {
		s.Transcode = c.RTPEngine.Codecs
	}
	s.RxRegistration = c.Rx.Registration != nil && *c.Rx.Registration
	s.RxRestoration, s.APN = c.Rx.Restoration != nil && *c.Rx.Restoration, c.Rx.APN
	s.KeepUDP, s.KeepTCP = time.Duration(c.NAT.KeepaliveUDP), time.Duration(c.NAT.KeepaliveTCP)
	s.Emergency = c.emergency()
	s.SCSCFRestoration = SCSCFRestoration{Enabled: c.IMS.SCSCFRestoration == nil || *c.IMS.SCSCFRestoration,
		// The wait is a local choice, the same as the BGCF's and IBCF's target_timeout.
		Wait:   cmp.Or(time.Duration(c.IMS.SCSCFTimeout), 4*time.Second),
		Reason: cmp.Or(c.IMS.SCSCFRestorationReason, "Please register again")}
	if f := c.Flood; f.Enabled != nil && *f.Enabled {
		s.Flood = &flood.Config{Window: time.Duration(f.Window), Limit: f.Limit, Ban: time.Duration(f.Ban)}
	}
	if c.Rx.ReleaseWait != nil {
		s.RxReleaseWait = time.Duration(*c.Rx.ReleaseWait)
	}
	s.N5NoAnswer, s.N5Registration = c.N5.NoAnswer, c.N5.Registration != nil && *c.N5.Registration
	if !c.N5Enabled() && s.N5NoAnswer == "" {
		s.N5NoAnswer = rxContinue // not used without N5
	}
	if c.N5.ReleaseWait != nil {
		s.N5ReleaseWait = time.Duration(*c.N5.ReleaseWait)
	}
	if t := c.SessionTimer; t.Enabled != nil && *t.Enabled {
		s.SessionInterval = time.Duration(t.Interval)
	}
	var err error
	if s.Addr, err = netip.ParseAddrPort(c.SIP.Listen); err != nil {
		return s, fmt.Errorf("sip.listen: %w", err)
	}
	for _, v := range c.IMS.ICSCF {
		a, err := netip.ParseAddrPort(v)
		if err != nil {
			return s, fmt.Errorf("ims.icscf: %w", err)
		}
		s.ICSCF = append(s.ICSCF, a)
	}
	for _, v := range c.IMS.Core {
		a, err := netip.ParseAddr(v)
		if err != nil {
			return s, fmt.Errorf("ims.core: %w", err)
		}
		s.Core = append(s.Core, a)
	}
	return s, s.Validate()
}

// emergency maps the emergency section; Validate reports what is missing.
func (c *Config) emergency() Emergency {
	e := c.Emergency
	out := Emergency{Enabled: e.Enabled != nil && *e.Enabled, Unregistered: e.Unregistered != nil && *e.Unregistered, GuestLimit: time.Duration(e.GuestCallLimit), Numbers: map[string]string{}, ECSCF: e.ECSCF,
		RxNoAnswer: e.RxNoAnswer, N5NoAnswer: e.N5NoAnswer, Reason: e.Reject.Reason, Contact: e.Reject.Contact != nil && *e.Reject.Contact}
	for n, u := range e.Numbers {
		out.Numbers[n] = strings.ToLower(u)
	}
	for _, u := range e.URNs {
		out.URNs = append(out.URNs, strings.ToLower(u))
	}
	if e.ResourcePriority != nil {
		out.ResourcePriority = *e.ResourcePriority
	}
	if e.Reject.Action != nil {
		out.Action = *e.Reject.Action
	}
	if !c.RxEnabled() && out.RxNoAnswer == "" {
		out.RxNoAnswer = rxContinue // not used without Rx
	}
	if !c.N5Enabled() && out.N5NoAnswer == "" {
		out.N5NoAnswer = rxContinue // not used without N5
	}
	return out
}

// Resolver returns the DNS client.
func (c *Config) Resolver() resolve.DNS {
	return resolve.NewClient(c.IMS.DNSServer, time.Duration(c.IMS.DNSTimeout))
}

// APILimits returns the management API limits.
func (c *Config) APILimits() mgmt.Limits { return c.API.Limits() }

// productName is the Diameter Product-Name.
const productName = "VectorCore P-CSCF"

// Level returns the log level of a validated Config.
func (c *Config) Level() slog.Level { return c.Log.LevelValue() }

// Validate reports every problem at once.
func (c *Config) Validate() error {
	errs := []error{c.Log.Validate(), c.SIP.Validate(), c.Transactions.Validate(), c.API.Validate()}
	// RFC 6223 §4.4 — whole seconds. A TCP connection must not close for being
	// idle between two keep-alives.
	if k := time.Duration(c.NAT.KeepaliveUDP); k < time.Second || k%time.Second != 0 {
		errs = append(errs, errors.New("nat.keepalive_udp must be whole seconds, at least 1s"))
	}
	if k := time.Duration(c.NAT.KeepaliveTCP); k < time.Second || k%time.Second != 0 || k >= time.Duration(c.SIP.TCPIdleTimeout) {
		errs = append(errs, errors.New("nat.keepalive_tcp must be whole seconds, at least 1s, and less than sip.tcp_idle_timeout"))
	}
	if f := c.Flood; f.Enabled == nil || *f.Enabled && (f.Window <= 0 || f.Limit < 1 || f.Ban <= 0) {
		errs = append(errs, errors.New("flood.enabled is required; when true, flood.window, flood.limit and flood.ban must be positive"))
	}
	if t := c.SessionTimer; t.Enabled == nil || *t.Enabled && t.Interval <= 0 {
		errs = append(errs, errors.New("session_timer.enabled is required; when true, session_timer.interval must be set"))
	}
	e := c.Emergency
	if e.Enabled == nil || e.Unregistered == nil || e.Reject.Contact == nil || e.Reject.Action == nil || e.Enabled != nil && *e.Enabled && e.ResourcePriority == nil {
		errs = append(errs, errors.New("emergency.enabled, emergency.unregistered, emergency.reject.action and emergency.reject.contact are required, and emergency.resource_priority when enabled"))
	}
	if c.ShutdownTimeout <= 0 {
		errs = append(errs, errors.New("shutdown_timeout must be positive"))
	}
	if _, err := c.Settings(); err != nil {
		errs = append(errs, err)
	}
	if _, err := netip.ParseAddrPort(c.IMS.DNSServer); err != nil {
		errs = append(errs, fmt.Errorf("ims.dns_server: %w", err))
	}
	if c.IPsec.Enabled == nil {
		errs = append(errs, errors.New("ipsec.enabled must be true or false"))
	} else if *c.IPsec.Enabled {
		s := c.IPsecSettings()
		var port uint16
		if a, err := netip.ParseAddrPort(c.SIP.Listen); err == nil {
			port = a.Port()
		}
		errs = append(errs, s.Validate(port))
	}
	if c.Rx.Enabled == nil {
		errs = append(errs, errors.New("rx.enabled must be true or false"))
	} else if *c.Rx.Enabled {
		errs = append(errs, c.validateRx())
	}
	if c.N5.Enabled == nil {
		errs = append(errs, errors.New("n5.enabled must be true or false"))
	} else if *c.N5.Enabled {
		errs = append(errs, c.validateN5())
	}
	if c.RTPEngine.Enabled == nil {
		errs = append(errs, errors.New("rtpengine.enabled must be true or false"))
	} else if *c.RTPEngine.Enabled {
		errs = append(errs, c.validateRTPEngine())
	}
	return errors.Join(errs...)
}

func (c *Config) validateRTPEngine() error {
	var errs []error
	if n := c.RTPEngine.NoAnswer; n != rxContinue && n != rxReject {
		errs = append(errs, errors.New("rtpengine.no_answer must be continue or reject"))
	}
	if t := c.RTPEngine.Transcoding; t == nil {
		errs = append(errs, errors.New("rtpengine.transcoding must be true or false"))
	} else if *t && len(c.RTPEngine.Codecs) == 0 {
		errs = append(errs, errors.New("rtpengine.codecs must name at least one codec when transcoding is on"))
	}
	rc, err := c.RTPEngineConfig()
	errs = append(errs, err)
	// The other side of a transaction gives up after 64*T1 (RFC 3261 §17.1.2.2
	// timer F). A message waits for every server in turn and then for the PCRF.
	// An answer may need an offer before it (TS 24.229 §6.7.2.8).
	wait := rc.Timeout * time.Duration(max(len(rc.Servers), 2))
	var policy config.Duration
	if c.RxEnabled() {
		policy = c.Rx.AnswerTimeout
	}
	if c.N5Enabled() {
		policy = max(policy, c.N5.AnswerTimeout)
	}
	wait += time.Duration(policy)
	if wait >= 64*time.Duration(c.Transactions.T1) {
		errs = append(errs, errors.New("rtpengine.timeout for every server, plus rx.answer_timeout or n5.answer_timeout, must be less than 64 times transactions.t1"))
	}
	return errors.Join(errs...)
}

func (c *Config) validateN5() error {
	x := c.N5
	var errs []error
	if x.PCF == "" && x.SCP == "" {
		errs = append(errs, errors.New("n5.pcf or n5.scp is required"))
	}
	if x.NFType != "PCSCF" && x.NFType != "AF" {
		errs = append(errs, errors.New("n5.nf_type must be PCSCF or AF"))
	}
	if _, err := netip.ParseAddrPort(x.Listen); err != nil {
		errs = append(errs, fmt.Errorf("n5.listen: %w", err))
	}
	switch {
	case strings.HasPrefix(x.NotifyURI, "http://"):
	case !strings.HasPrefix(x.NotifyURI, "https://"):
		errs = append(errs, errors.New("n5.notify_uri must start with http:// or https://"))
	case x.TLSCAFile == "" || x.TLSCertFile == "" || x.TLSKeyFile == "":
		errs = append(errs, errors.New("n5.notify_uri with https:// needs n5.tls_ca_file, n5.tls_cert_file and n5.tls_key_file"))
	default:
		if _, err := c.n5ServerTLS(); err != nil {
			errs = append(errs, fmt.Errorf("n5.notify_uri: %w", err))
		}
	}
	if x.DNN == nil {
		errs = append(errs, errors.New(`n5.dnn is required ("" to leave it out)`))
	}
	if x.NoAnswer != rxContinue && x.NoAnswer != rxReject {
		errs = append(errs, errors.New("n5.no_answer must be continue or reject"))
	}
	if c.Emergency.N5NoAnswer != rxContinue && c.Emergency.N5NoAnswer != rxReject {
		errs = append(errs, errors.New("emergency.n5_no_answer must be continue or reject when n5 is on"))
	}
	if x.ReleaseWait == nil || *x.ReleaseWait < 0 {
		errs = append(errs, errors.New("n5.release_wait must be 0s or more"))
	}
	if x.Registration == nil {
		errs = append(errs, errors.New("n5.registration must be true or false"))
	}
	if x.RetryFor == nil || *x.RetryFor < 0 || x.RetryInterval <= 0 {
		errs = append(errs, errors.New("n5.retry_for must be 0s or more, and n5.retry_interval positive"))
	}
	// As for Rx: a response waits for the PCF (RFC 3261 §17.1.2.2 timer F).
	if x.AnswerTimeout <= 0 || x.AnswerTimeout >= 64*c.Transactions.T1 {
		errs = append(errs, errors.New("n5.answer_timeout must be positive and less than 64 times transactions.t1"))
	}
	if (x.TLSCertFile == "") != (x.TLSKeyFile == "") {
		errs = append(errs, errors.New("n5.tls_cert_file and n5.tls_key_file must be set together"))
	} else if _, err := c.NewN5("", slog.New(slog.DiscardHandler)); err != nil {
		errs = append(errs, fmt.Errorf("n5: %w", err))
	}
	return errors.Join(errs...)
}

func (c *Config) validateRx() error {
	var errs []error
	if c.Rx.NoAnswer != rxContinue && c.Rx.NoAnswer != rxReject {
		errs = append(errs, errors.New("rx.no_answer must be continue or reject"))
	}
	if c.Rx.ReleaseWait == nil || *c.Rx.ReleaseWait < 0 {
		errs = append(errs, errors.New("rx.release_wait must be 0s or more"))
	}
	if c.Rx.Registration == nil {
		errs = append(errs, errors.New("rx.registration must be true or false"))
	}
	if c.Rx.Restoration == nil || *c.Rx.Restoration && c.Rx.APN == "" {
		errs = append(errs, errors.New("rx.restoration must be true or false, and rx.apn is needed when it is true"))
	}
	if c.Rx.RetryFor == nil || *c.Rx.RetryFor < 0 || c.Rx.RetryInterval <= 0 {
		errs = append(errs, errors.New("rx.retry_for must be 0s or more, and rx.retry_interval positive"))
	}
	// A response waits for the PCRF; the other side gives up after 64*T1
	// (RFC 3261 §17.1.2.2 timer F).
	if c.Rx.AnswerTimeout >= 64*c.Transactions.T1 {
		errs = append(errs, errors.New("rx.answer_timeout must be less than 64 times transactions.t1"))
	}
	// The peers check their own settings.
	if _, _, err := c.NewDiameter(slog.New(slog.DiscardHandler)); err != nil {
		errs = append(errs, fmt.Errorf("diameter: %w", err))
	}
	return errors.Join(errs...)
}
