package config

import (
	"fmt"
	"net/netip"
	"strings"
)

// ParsePrefix reads an address list entry: an address ("10.0.0.1") or a range
// in CIDR notation ("10.0.0.0/24"). A range with bits set after the prefix
// ("10.0.0.1/24") is refused, as it is probably a typing error.
func ParsePrefix(v string) (netip.Prefix, error) {
	if !strings.Contains(v, "/") {
		a, err := netip.ParseAddr(v)
		if err != nil {
			return netip.Prefix{}, err
		}
		a = a.Unmap()
		return netip.PrefixFrom(a, a.BitLen()), nil
	}
	p, err := netip.ParsePrefix(v)
	if err != nil {
		return netip.Prefix{}, err
	}
	if p != p.Masked() {
		return netip.Prefix{}, fmt.Errorf("%q has bits set after the prefix; did you mean %q?", v, p.Masked())
	}
	return p, nil
}
