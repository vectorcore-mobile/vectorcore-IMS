package resolve

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/miekg/dns" // the Go standard library has no NAPTR lookup
)

// NAPTR is one record (RFC 3403 §4.1).
type NAPTR struct {
	Order, Preference                   uint16
	Flags, Service, Regexp, Replacement string
}

// Client asks one DNS server. It implements DNS.
type Client struct {
	*net.Resolver
	server  string
	timeout time.Duration
}

// NewClient creates a Client for a server given as address and port.
func NewClient(server string, timeout time.Duration) *Client {
	return &Client{server: server, timeout: timeout, Resolver: &net.Resolver{PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, network, server)
		}}}
}

// LookupNAPTR returns the NAPTR records of name, or none if it has none.
func (c *Client) LookupNAPTR(ctx context.Context, name string) ([]NAPTR, error) {
	q := new(dns.Msg)
	q.SetQuestion(dns.Fqdn(name), dns.TypeNAPTR)
	r, _, err := (&dns.Client{Timeout: c.timeout}).ExchangeContext(ctx, q, c.server)
	if err == nil && r.Truncated { // RFC 1035 §4.2.1 — ask again over TCP
		r, _, err = (&dns.Client{Net: "tcp", Timeout: c.timeout}).ExchangeContext(ctx, q, c.server)
	}
	if err != nil {
		return nil, err
	}
	if r.Rcode != dns.RcodeSuccess && r.Rcode != dns.RcodeNameError {
		return nil, fmt.Errorf("resolve: NAPTR %s: %s", name, dns.RcodeToString[r.Rcode])
	}
	var out []NAPTR
	for _, rr := range r.Answer {
		if n, ok := rr.(*dns.NAPTR); ok {
			out = append(out, NAPTR{n.Order, n.Preference, n.Flags, n.Service, n.Regexp, strings.TrimSuffix(n.Replacement, ".")})
		}
	}
	return out, nil
}
