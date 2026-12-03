// Package pcscf holds P-CSCF behaviour and configuration.
package pcscf

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"time"

	"vectorcore-ims/internal/config"
	"vectorcore-ims/internal/mgmt"
	"vectorcore-ims/internal/transport"
)

// Config is the P-CSCF configuration file. Every field is required.
type Config struct {
	LogLevel        string          `yaml:"log_level"`
	ShutdownTimeout config.Duration `yaml:"shutdown_timeout"`
	SIP             struct {
		Listen            string          `yaml:"listen"`
		MaxMessageBytes   int             `yaml:"max_message_bytes"`
		MaxTCPConnections int             `yaml:"max_tcp_connections"`
		TCPIdleTimeout    config.Duration `yaml:"tcp_idle_timeout"`
		TCPConnectTimeout config.Duration `yaml:"tcp_connect_timeout"`
		TCPWriteTimeout   config.Duration `yaml:"tcp_write_timeout"`
		TCPQueue          int             `yaml:"tcp_queue"`
	} `yaml:"sip"`
	API struct {
		Listen      string          `yaml:"listen"`
		ReadTimeout config.Duration `yaml:"read_timeout"`
		IdleTimeout config.Duration `yaml:"idle_timeout"`
	} `yaml:"api"`
}

// SIPAddr returns the SIP listen address of a validated Config.
func (c *Config) SIPAddr() netip.AddrPort { return netip.MustParseAddrPort(c.SIP.Listen) }

// SIPLimits returns the SIP limits.
func (c *Config) SIPLimits() transport.Limits {
	return transport.Limits{MaxMessageBytes: c.SIP.MaxMessageBytes, MaxTCPConnections: c.SIP.MaxTCPConnections,
		TCPIdleTimeout: time.Duration(c.SIP.TCPIdleTimeout), TCPConnectTimeout: time.Duration(c.SIP.TCPConnectTimeout),
		TCPWriteTimeout: time.Duration(c.SIP.TCPWriteTimeout), TCPQueue: c.SIP.TCPQueue}
}

// APILimits returns the management API limits.
func (c *Config) APILimits() mgmt.Limits {
	return mgmt.Limits{ReadTimeout: time.Duration(c.API.ReadTimeout), IdleTimeout: time.Duration(c.API.IdleTimeout)}
}

// Level returns the log level of a validated Config.
func (c *Config) Level() slog.Level {
	var l slog.Level
	_ = l.UnmarshalText([]byte(c.LogLevel))
	return l
}

// Validate reports every problem at once.
func (c *Config) Validate() error {
	var errs []error
	if err := new(slog.Level).UnmarshalText([]byte(c.LogLevel)); err != nil {
		errs = append(errs, errors.New("log_level must be debug, info, warn or error"))
	}
	if c.ShutdownTimeout <= 0 {
		errs = append(errs, errors.New("shutdown_timeout must be positive"))
	}
	if _, err := netip.ParseAddrPort(c.SIP.Listen); err != nil {
		errs = append(errs, fmt.Errorf("sip.listen: %w", err))
	}
	if err := c.SIPLimits().Validate(); err != nil {
		errs = append(errs, fmt.Errorf("sip: %w", err))
	}
	api, err := netip.ParseAddrPort(c.API.Listen)
	if err != nil {
		errs = append(errs, fmt.Errorf("api.listen: %w", err))
	} else if !api.Addr().IsLoopback() {
		// OPEN: HANDOFF §8 — how do web UI users log in? Until that is decided
		// the API has no login, so it may only listen on this machine.
		errs = append(errs, errors.New("api.listen must be a loopback address until login is implemented"))
	}
	if c.API.ReadTimeout <= 0 || c.API.IdleTimeout <= 0 {
		errs = append(errs, errors.New("api.read_timeout and api.idle_timeout must be positive"))
	}
	return errors.Join(errs...)
}
