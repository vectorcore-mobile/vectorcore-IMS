package config

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"time"

	"vectorcore-ims/internal/diameter"
	"vectorcore-ims/internal/diameter/codec"
	"vectorcore-ims/internal/mgmt"
	"vectorcore-ims/internal/transport"
	"vectorcore-ims/internal/txn"
)

// The sections below are shared by every CSCF's configuration file. Each one's
// Validate names fields by their place in the file.

// MaxRecent bounds log.recent; each record is kept in memory and sent to the
// web UI every few seconds. A local choice.
const MaxRecent = 1000

// Log is the "log" section.
type Log struct {
	Level  string  `yaml:"level" enum:"debug,info,warn,error"`
	File   *string `yaml:"file"`   // "" for none
	Recent int     `yaml:"recent"` // records kept for the web UI
}

// LevelValue returns the level of a validated section.
func (l Log) LevelValue() slog.Level {
	var v slog.Level
	_ = v.UnmarshalText([]byte(l.Level))
	return v
}

func (l Log) Validate() error {
	var errs []error
	if err := new(slog.Level).UnmarshalText([]byte(l.Level)); err != nil || l.Level == "" {
		errs = append(errs, errors.New("log.level must be debug, info, warn or error"))
	}
	if l.File == nil {
		errs = append(errs, errors.New(`log.file must be a path, or "" for none`))
	}
	if l.Recent < 1 || l.Recent > MaxRecent {
		errs = append(errs, fmt.Errorf("log.recent must be 1-%d", MaxRecent))
	}
	return errors.Join(errs...)
}

// SIP is the "sip" section.
type SIP struct {
	Listen            string   `yaml:"listen"`
	MaxMessageBytes   int      `yaml:"max_message_bytes"`
	MaxTCPConnections int      `yaml:"max_tcp_connections"`
	TCPIdleTimeout    Duration `yaml:"tcp_idle_timeout"`
	TCPConnectTimeout Duration `yaml:"tcp_connect_timeout"`
	TCPWriteTimeout   Duration `yaml:"tcp_write_timeout"`
	TCPQueue          int      `yaml:"tcp_queue"`
	Trace             *bool    `yaml:"trace"`
}

// Addr returns the listen address of a validated section.
func (s SIP) Addr() netip.AddrPort { return netip.MustParseAddrPort(s.Listen) }

// Limits returns the transport limits.
func (s SIP) Limits() transport.Limits {
	return transport.Limits{MaxMessageBytes: s.MaxMessageBytes, MaxTCPConnections: s.MaxTCPConnections,
		TCPIdleTimeout: time.Duration(s.TCPIdleTimeout), TCPConnectTimeout: time.Duration(s.TCPConnectTimeout),
		TCPWriteTimeout: time.Duration(s.TCPWriteTimeout), TCPQueue: s.TCPQueue}
}

func (s SIP) Validate() error {
	var errs []error
	if _, err := netip.ParseAddrPort(s.Listen); err != nil {
		errs = append(errs, fmt.Errorf("sip.listen: %w", err))
	}
	if s.Trace == nil {
		errs = append(errs, errors.New("sip.trace must be true or false"))
	}
	if err := s.Limits().Validate(); err != nil {
		errs = append(errs, fmt.Errorf("sip: %w", err))
	}
	return errors.Join(errs...)
}

// Transactions is the "transactions" section.
type Transactions struct {
	Max    int      `yaml:"max"`
	T1     Duration `yaml:"t1"`
	T2     Duration `yaml:"t2"`
	T4     Duration `yaml:"t4"`
	TimerD Duration `yaml:"timer_d"`
	TimerC Duration `yaml:"timer_c"`
}

// Timers returns the transaction timers.
func (t Transactions) Timers() txn.Timers {
	return txn.Timers{T1: time.Duration(t.T1), T2: time.Duration(t.T2), T4: time.Duration(t.T4), D: time.Duration(t.TimerD)}
}

func (t Transactions) Validate() error {
	var errs []error
	if err := t.Timers().Validate(); err != nil {
		errs = append(errs, fmt.Errorf("transactions: %w", err))
	}
	if t.Max <= 0 {
		errs = append(errs, errors.New("transactions.max must be positive"))
	}
	if t.TimerC <= Duration(3*time.Minute) {
		errs = append(errs, errors.New("transactions.timer_c must be more than 3m")) // TS 24.229 table 7.7.1
	}
	return errors.Join(errs...)
}

// DiameterPeer is one Diameter server or agent to connect to.
type DiameterPeer struct {
	Name      string `yaml:"name"`
	FQDN      string `yaml:"fqdn"`
	Address   string `yaml:"address"`
	Transport string `yaml:"transport" enum:"tcp,sctp"`
}

// Diameter is the "diameter" section.
type Diameter struct {
	LocalFQDN         string         `yaml:"local_fqdn"`
	LocalRealm        string         `yaml:"local_realm"`
	DestinationRealm  string         `yaml:"destination_realm"`
	Policy            string         `yaml:"policy" enum:"backup,round_robin"`
	Peers             []DiameterPeer `yaml:"peers"`
	DialTimeout       Duration       `yaml:"dial_timeout"`
	CapabilityTimeout Duration       `yaml:"capability_timeout"`
	DisconnectTimeout Duration       `yaml:"disconnect_timeout"`
	ReconnectInterval Duration       `yaml:"reconnect_interval"`
	WatchdogInterval  Duration       `yaml:"watchdog_interval"`
	MaxMessageBytes   uint32         `yaml:"max_message_bytes"`
	QueueLength       int            `yaml:"queue_length"`
}

// PeerConfigs returns one peer configuration for each listed peer. product is
// the Product-Name and apps the 3GPP applications offered in the capabilities
// exchange.
func (d Diameter) PeerConfigs(product string, apps []uint32) (out []diameter.Config) {
	for _, p := range d.Peers {
		out = append(out, diameter.Config{Name: p.Name, Address: p.Address, Transport: p.Transport, PeerFQDN: p.FQDN,
			LocalFQDN: d.LocalFQDN, LocalRealm: d.LocalRealm, ProductName: product,
			VendorID: codec.Vendor3GPP, AppIDs: apps,
			DialTimeout: time.Duration(d.DialTimeout), CapabilityTimeout: time.Duration(d.CapabilityTimeout),
			DisconnectTimeout: time.Duration(d.DisconnectTimeout), ReconnectInterval: time.Duration(d.ReconnectInterval),
			WatchdogInterval: time.Duration(d.WatchdogInterval), MaxMessageBytes: d.MaxMessageBytes, QueueLength: d.QueueLength})
	}
	return out
}

// NewPool connects one peer for each listed peer; handle answers their requests.
func (d Diameter) NewPool(product string, apps []uint32, handle diameter.RequestHandler, log *slog.Logger) (*diameter.Pool, error) {
	var peers []*diameter.Peer
	for _, pc := range d.PeerConfigs(product, apps) {
		p, err := diameter.NewPeer(pc, handle, log)
		if err != nil {
			return nil, err
		}
		peers = append(peers, p)
	}
	return diameter.NewPool(log, diameter.Policy(d.Policy), peers...)
}

// API is the "api" section.
type API struct {
	Listen      string   `yaml:"listen"`
	ReadTimeout Duration `yaml:"read_timeout"`
	IdleTimeout Duration `yaml:"idle_timeout"`
}

// Limits returns the management API limits.
func (a API) Limits() mgmt.Limits {
	return mgmt.Limits{ReadTimeout: time.Duration(a.ReadTimeout), IdleTimeout: time.Duration(a.IdleTimeout)}
}

func (a API) Validate() error {
	var errs []error
	// OPEN: HANDOFF §8 — how do web UI users log in? Until that is decided the
	// API has no login. It may listen on any address (lab decision 2026-12-03).
	if _, err := netip.ParseAddrPort(a.Listen); err != nil {
		errs = append(errs, fmt.Errorf("api.listen: %w", err))
	}
	if a.ReadTimeout <= 0 || a.IdleTimeout <= 0 {
		errs = append(errs, errors.New("api.read_timeout and api.idle_timeout must be positive"))
	}
	return errors.Join(errs...)
}

// CommonRestart lists the settings of the common sections that are put in
// use only at start: sockets, transaction limits, log file, Diameter peers.
// sip.trace and log.level are not among them.
var CommonRestart = []string{"log.file", "log.recent", "shutdown_timeout", "sip.listen", "sip.max_message_bytes",
	"sip.max_tcp_connections", "sip.tcp_idle_timeout", "sip.tcp_connect_timeout", "sip.tcp_write_timeout",
	"sip.tcp_queue", "transactions", "diameter", "api"}
