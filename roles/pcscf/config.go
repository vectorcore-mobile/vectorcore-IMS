// Package pcscf holds P-CSCF behaviour and configuration.
package pcscf

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"time"

	"vectorcore-ims/internal/config"
	"vectorcore-ims/internal/diameter"
	"vectorcore-ims/internal/diameter/codec"
	"vectorcore-ims/internal/flood"
	"vectorcore-ims/internal/mgmt"
	"vectorcore-ims/internal/proxy"
	"vectorcore-ims/internal/resolve"
	"vectorcore-ims/internal/rtpengine"
	"vectorcore-ims/internal/rx"
	"vectorcore-ims/internal/secagree"
	"vectorcore-ims/internal/transport"
	"vectorcore-ims/internal/txn"
)

// Config is the P-CSCF configuration file. Every field is required, except that
// only one of ims.icscf_uri and ims.icscf is set, and that diameter and the rest
// of rx, rtpengine and ipsec are not read when they are off.
type Config struct {
	Log struct {
		Level  string  `yaml:"level"`
		File   *string `yaml:"file"`   // "" for none
		Recent int     `yaml:"recent"` // records kept for the web UI
	} `yaml:"log"`
	ShutdownTimeout config.Duration `yaml:"shutdown_timeout"`
	SIP             struct {
		Listen            string          `yaml:"listen"`
		MaxMessageBytes   int             `yaml:"max_message_bytes"`
		MaxTCPConnections int             `yaml:"max_tcp_connections"`
		TCPIdleTimeout    config.Duration `yaml:"tcp_idle_timeout"`
		TCPConnectTimeout config.Duration `yaml:"tcp_connect_timeout"`
		TCPWriteTimeout   config.Duration `yaml:"tcp_write_timeout"`
		TCPQueue          int             `yaml:"tcp_queue"`
		Trace             *bool           `yaml:"trace"`
	} `yaml:"sip"`
	Transactions struct {
		Max    int             `yaml:"max"`
		T1     config.Duration `yaml:"t1"`
		T2     config.Duration `yaml:"t2"`
		T4     config.Duration `yaml:"t4"`
		TimerD config.Duration `yaml:"timer_d"`
		TimerC config.Duration `yaml:"timer_c"`
	} `yaml:"transactions"`
	IMS struct {
		Host           string          `yaml:"host"`
		VisitedNetwork string          `yaml:"visited_network"`
		IOI            string          `yaml:"ioi"`
		ICSCFURI       string          `yaml:"icscf_uri"`
		ICSCF          []string        `yaml:"icscf"`
		Core           []string        `yaml:"core"`
		RouteMismatch  string          `yaml:"route_mismatch"`
		DNSServer      string          `yaml:"dns_server"`
		DNSTimeout     config.Duration `yaml:"dns_timeout"`
	} `yaml:"ims"`
	// When IPsec is off, a phone that demands sec-agree gets 420 and may register
	// without it (RFC 3261 §16.3 item 5).
	IPsec struct {
		Enabled      *bool           `yaml:"enabled"`
		ServerPort   uint16          `yaml:"server_port"`
		ClientPorts  []uint16        `yaml:"client_ports"`
		Suites       []string        `yaml:"suites"`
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
		NoAnswer      string           `yaml:"no_answer"`
		ReleaseWait   *config.Duration `yaml:"release_wait"`
		Registration  *bool            `yaml:"registration"`
		RetryInterval config.Duration  `yaml:"retry_interval"`
		RetryFor      *config.Duration `yaml:"retry_for"`
		Restoration   *bool            `yaml:"restoration"`
		APN           string           `yaml:"apn"`
	} `yaml:"rx"`
	RTPEngine struct {
		Enabled      *bool           `yaml:"enabled"`
		Servers      []string        `yaml:"servers"`
		Timeout      config.Duration `yaml:"timeout"`
		Retransmit   config.Duration `yaml:"retransmit"`
		PingInterval config.Duration `yaml:"ping_interval"`
		NoAnswer     string          `yaml:"no_answer"`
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
	Emergency struct {
		Enabled          *bool             `yaml:"enabled"`
		Unregistered     *bool             `yaml:"unregistered"`
		GuestCallLimit   config.Duration   `yaml:"guest_call_limit"`
		Numbers          map[string]string `yaml:"numbers"`
		URNs             []string          `yaml:"urns"`
		ECSCF            []string          `yaml:"ecscf"`
		ResourcePriority *string           `yaml:"resource_priority"`
		RxNoAnswer       string            `yaml:"rx_no_answer"`
		Reject           struct {
			Reason  string  `yaml:"reason"`
			Action  *string `yaml:"action"`
			Contact *bool   `yaml:"contact"`
		} `yaml:"reject"`
	} `yaml:"emergency"`
	Diameter struct {
		LocalFQDN         string          `yaml:"local_fqdn"`
		LocalRealm        string          `yaml:"local_realm"`
		DestinationRealm  string          `yaml:"destination_realm"`
		Policy            string          `yaml:"policy"`
		Peers             []DiameterPeer  `yaml:"peers"`
		DialTimeout       config.Duration `yaml:"dial_timeout"`
		CapabilityTimeout config.Duration `yaml:"capability_timeout"`
		DisconnectTimeout config.Duration `yaml:"disconnect_timeout"`
		ReconnectInterval config.Duration `yaml:"reconnect_interval"`
		WatchdogInterval  config.Duration `yaml:"watchdog_interval"`
		MaxMessageBytes   uint32          `yaml:"max_message_bytes"`
		QueueLength       int             `yaml:"queue_length"`
	} `yaml:"diameter"`
	API struct {
		Listen      string          `yaml:"listen"`
		ReadTimeout config.Duration `yaml:"read_timeout"`
		IdleTimeout config.Duration `yaml:"idle_timeout"`
	} `yaml:"api"`
}

// DiameterPeer is one DRA or PCRF to connect to.
type DiameterPeer struct {
	Name      string `yaml:"name"`
	FQDN      string `yaml:"fqdn"`
	Address   string `yaml:"address"`
	Transport string `yaml:"transport"`
}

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

// PeerConfigs returns the Diameter peers, in order of preference.
func (c *Config) PeerConfigs() (out []diameter.Config) {
	d := c.Diameter
	for _, p := range d.Peers {
		out = append(out, diameter.Config{Name: p.Name, Address: p.Address, Transport: p.Transport, PeerFQDN: p.FQDN,
			LocalFQDN: d.LocalFQDN, LocalRealm: d.LocalRealm, ProductName: "VectorCore P-CSCF",
			VendorID: codec.Vendor3GPP, AppIDs: []uint32{rx.AppID}, // TS 29.214 §5.2
			DialTimeout: time.Duration(d.DialTimeout), CapabilityTimeout: time.Duration(d.CapabilityTimeout),
			DisconnectTimeout: time.Duration(d.DisconnectTimeout), ReconnectInterval: time.Duration(d.ReconnectInterval),
			WatchdogInterval: time.Duration(d.WatchdogInterval), MaxMessageBytes: d.MaxMessageBytes, QueueLength: d.QueueLength})
	}
	return out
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
	var peers []*diameter.Peer
	for _, pc := range c.PeerConfigs() {
		p, err := diameter.NewPeer(pc, client.Handle, log)
		if err != nil {
			return nil, nil, err
		}
		peers = append(peers, p)
	}
	pool, err := diameter.NewPool(log, diameter.Policy(c.Diameter.Policy), peers...)
	if err != nil {
		return nil, nil, err
	}
	client.Attach(pool)
	return client, pool, nil
}

// SIPAddr returns the SIP listen address of a validated Config.
func (c *Config) SIPAddr() netip.AddrPort { return netip.MustParseAddrPort(c.SIP.Listen) }

// SIPLimits returns the SIP limits.
func (c *Config) SIPLimits() transport.Limits {
	return transport.Limits{MaxMessageBytes: c.SIP.MaxMessageBytes, MaxTCPConnections: c.SIP.MaxTCPConnections,
		TCPIdleTimeout: time.Duration(c.SIP.TCPIdleTimeout), TCPConnectTimeout: time.Duration(c.SIP.TCPConnectTimeout),
		TCPWriteTimeout: time.Duration(c.SIP.TCPWriteTimeout), TCPQueue: c.SIP.TCPQueue}
}

// Timers returns the transaction timers.
func (c *Config) Timers() txn.Timers {
	t := c.Transactions
	return txn.Timers{T1: time.Duration(t.T1), T2: time.Duration(t.T2), T4: time.Duration(t.T4), D: time.Duration(t.TimerD)}
}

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
	if f := c.Flood; f.Enabled != nil && *f.Enabled {
		s.Flood = &flood.Config{Window: time.Duration(f.Window), Limit: f.Limit, Ban: time.Duration(f.Ban)}
	}
	if c.Rx.ReleaseWait != nil {
		s.RxReleaseWait = time.Duration(*c.Rx.ReleaseWait)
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
		RxNoAnswer: e.RxNoAnswer, Reason: e.Reject.Reason, Contact: e.Reject.Contact != nil && *e.Reject.Contact}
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
	return out
}

// Resolver returns the DNS client.
func (c *Config) Resolver() resolve.DNS {
	return resolve.NewClient(c.IMS.DNSServer, time.Duration(c.IMS.DNSTimeout))
}

// APILimits returns the management API limits.
func (c *Config) APILimits() mgmt.Limits {
	return mgmt.Limits{ReadTimeout: time.Duration(c.API.ReadTimeout), IdleTimeout: time.Duration(c.API.IdleTimeout)}
}

// maxRecent bounds log.recent; each record is kept in memory and sent to the
// web UI every few seconds. A local choice.
const maxRecent = 1000

// Level returns the log level of a validated Config.
func (c *Config) Level() slog.Level {
	var l slog.Level
	_ = l.UnmarshalText([]byte(c.Log.Level))
	return l
}

// Validate reports every problem at once.
func (c *Config) Validate() error {
	var errs []error
	if err := new(slog.Level).UnmarshalText([]byte(c.Log.Level)); err != nil || c.Log.Level == "" {
		errs = append(errs, errors.New("log.level must be debug, info, warn or error"))
	}
	if c.Log.File == nil {
		errs = append(errs, errors.New(`log.file must be a path, or "" for none`))
	}
	if c.Log.Recent < 1 || c.Log.Recent > maxRecent {
		errs = append(errs, fmt.Errorf("log.recent must be 1-%d", maxRecent))
	}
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
	e := c.Emergency
	if e.Enabled == nil || e.Unregistered == nil || e.Reject.Contact == nil || e.Reject.Action == nil || e.Enabled != nil && *e.Enabled && e.ResourcePriority == nil {
		errs = append(errs, errors.New("emergency.enabled, emergency.unregistered, emergency.reject.action and emergency.reject.contact are required, and emergency.resource_priority when enabled"))
	}
	if c.ShutdownTimeout <= 0 {
		errs = append(errs, errors.New("shutdown_timeout must be positive"))
	}
	if _, err := netip.ParseAddrPort(c.SIP.Listen); err != nil {
		errs = append(errs, fmt.Errorf("sip.listen: %w", err))
	}
	if c.SIP.Trace == nil {
		errs = append(errs, errors.New("sip.trace must be true or false"))
	}
	if err := c.SIPLimits().Validate(); err != nil {
		errs = append(errs, fmt.Errorf("sip: %w", err))
	}
	// OPEN: HANDOFF §8 — how do web UI users log in? Until that is decided the
	// API has no login. It may listen on any address (lab decision 2026-12-03).
	if _, err := netip.ParseAddrPort(c.API.Listen); err != nil {
		errs = append(errs, fmt.Errorf("api.listen: %w", err))
	}
	if _, err := c.Settings(); err != nil {
		errs = append(errs, err)
	}
	if _, err := netip.ParseAddrPort(c.IMS.DNSServer); err != nil {
		errs = append(errs, fmt.Errorf("ims.dns_server: %w", err))
	}
	if err := c.Timers().Validate(); err != nil {
		errs = append(errs, fmt.Errorf("transactions: %w", err))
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
	if c.RTPEngine.Enabled == nil {
		errs = append(errs, errors.New("rtpengine.enabled must be true or false"))
	} else if *c.RTPEngine.Enabled {
		errs = append(errs, c.validateRTPEngine())
	}
	if c.Transactions.Max <= 0 {
		errs = append(errs, errors.New("transactions.max must be positive"))
	}
	if c.Transactions.TimerC <= config.Duration(3*time.Minute) {
		errs = append(errs, errors.New("transactions.timer_c must be more than 3m")) // TS 24.229 table 7.7.1
	}
	if c.API.ReadTimeout <= 0 || c.API.IdleTimeout <= 0 {
		errs = append(errs, errors.New("api.read_timeout and api.idle_timeout must be positive"))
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
	if c.RxEnabled() {
		wait += time.Duration(c.Rx.AnswerTimeout)
	}
	if wait >= 64*time.Duration(c.Transactions.T1) {
		errs = append(errs, errors.New("rtpengine.timeout for every server, plus rx.answer_timeout, must be less than 64 times transactions.t1"))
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
