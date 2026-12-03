// Package resolve finds addresses for a SIP URI (RFC 3263 §4).
package resolve

import (
	"cmp"
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"

	"vectorcore-ims/internal/sip"
)

// ErrNoAddress means a name gave no usable address.
var ErrNoAddress = errors.New("resolve: no address")

// Address is one place to try.
type Address struct {
	Network string // "udp" or "tcp"
	Addr    netip.AddrPort
}

// DNS is what is needed from a DNS client.
type DNS interface {
	LookupNAPTR(ctx context.Context, name string) ([]NAPTR, error)
	LookupSRV(ctx context.Context, service, proto, name string) (string, []*net.SRV, error)
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// URI returns addresses in the order to try them.
func URI(ctx context.Context, d DNS, u sip.URI) ([]Address, error) {
	if u.Scheme != "sip" {
		return nil, errors.New("resolve: only sip URIs are supported")
	}
	host := u.Host
	if m, ok := u.Params.Get("maddr"); ok {
		host = strings.Trim(m, "[]") // §4: TARGET is maddr when present
	}
	network := ""
	if t, ok := u.Params.Get("transport"); ok {
		network = strings.ToLower(t)
		if network != "udp" && network != "tcp" {
			return nil, errors.New("resolve: unsupported transport " + network)
		}
	}
	port := uint16(u.Port)
	if ip, err := netip.ParseAddr(host); err == nil {
		// §4.1, §4.2 — an address needs no lookup; UDP is the default for sip.
		return []Address{{orUDP(network), netip.AddrPortFrom(ip, orPort(port))}}, nil
	}
	if port != 0 {
		return hosts(ctx, d, host, orUDP(network), port) // §4.1, §4.2
	}
	networks := []string{"udp", "tcp"}
	if network == "" {
		// §4.1 — NAPTR only when the URI has no transport and no port.
		records, err := d.LookupNAPTR(ctx, host)
		if err != nil {
			// A failed question is not "no records": guessing SRV could pick a
			// transport the operator does not want.
			return nil, err
		}
		if use := usable(records); len(use) > 0 {
			for _, r := range use {
				if out := srv(ctx, d, naptrNetworks[strings.ToUpper(r.Service)], "", "", r.Replacement); len(out) > 0 {
					return out, nil
				}
			}
			return nil, ErrNoAddress
		}
	} else {
		networks = []string{network}
	}
	var out []Address
	for _, n := range networks {
		out = append(out, srv(ctx, d, n, "sip", n, host)...)
	}
	if len(out) > 0 {
		return out, nil
	}
	return hosts(ctx, d, host, orUDP(network), orPort(port)) // §4.2, no SRV records
}

// naptrNetworks are the services we can use (§4.1). D2S, SIPS and websocket
// services are discarded: SCTP and TLS are not supported for SIP.
var naptrNetworks = map[string]string{"SIP+D2U": "udp", "SIP+D2T": "tcp"}

// usable returns the records to try, best first. Only the lowest order that has
// any is used (RFC 3403 §4.1).
//
// OPEN: RFC 3263 §4.1 — if NAPTR records exist but none is usable, is that the
// same as having none? It is treated so, and SRV is asked.
func usable(records []NAPTR) []NAPTR {
	var out []NAPTR
	for _, r := range records {
		// §4.1 — flag "s", empty regular expression, SRV name as replacement.
		if naptrNetworks[strings.ToUpper(r.Service)] != "" && strings.EqualFold(r.Flags, "s") && r.Regexp == "" && r.Replacement != "" {
			out = append(out, r)
		}
	}
	slices.SortStableFunc(out, func(a, b NAPTR) int {
		return cmp.Or(cmp.Compare(a.Order, b.Order), cmp.Compare(a.Preference, b.Preference))
	})
	for i := range out {
		if out[i].Order != out[0].Order {
			return out[:i]
		}
	}
	return out
}

func srv(ctx context.Context, d DNS, network, service, proto, name string) (out []Address) {
	_, records, err := d.LookupSRV(ctx, service, proto, name)
	if err != nil {
		return nil
	}
	for _, r := range records {
		if a, err := hosts(ctx, d, strings.TrimSuffix(r.Target, "."), network, r.Port); err == nil {
			out = append(out, a...)
		}
	}
	return out
}

func hosts(ctx context.Context, d DNS, host, network string, port uint16) ([]Address, error) {
	ips, err := d.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	var out []Address
	for _, ip := range ips {
		out = append(out, Address{network, netip.AddrPortFrom(ip.Unmap(), port)})
	}
	if len(out) == 0 {
		return nil, ErrNoAddress
	}
	return out, nil
}

func orUDP(n string) string {
	if n == "" {
		return "udp"
	}
	return n
}

func orPort(p uint16) uint16 {
	if p == 0 {
		return 5060 // §4.2
	}
	return p
}
