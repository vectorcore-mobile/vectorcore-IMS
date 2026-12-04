// Package secagree reads and writes the ipsec-3gpp security agreement headers
// (RFC 3329 as profiled by TS 33.203 Annex H) and derives ESP keys (Annex I).
package secagree

import (
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// Suite is an integrity and encryption algorithm pair.
type Suite struct{ Alg, EAlg string }

// Mechanism is one ipsec-3gpp sec-mechanism in ESP transport mode.
type Mechanism struct {
	Suite
	SPIC, SPIS   uint32
	PortC, PortS uint16
}

// ErrNone means that no usable mechanism was offered.
var ErrNone = errors.New("no usable ipsec-3gpp mechanism")

// Supported reports whether the pinned release allows s and Keys can serve it.
//
// TS 33.203 Annex H. hmac-md5-96 and des-ede3-cbc are removed there.
func (s Suite) Supported() bool {
	switch s.Alg {
	case "hmac-sha-1-96":
		return s.EAlg == "null" || s.EAlg == "aes-cbc"
	case "null":
		return s.EAlg == "aes-gcm"
	case "aes-gmac":
		return s.EAlg == "null"
	}
	return false
}

// Same reports whether two Security-* lists hold the same mechanisms with the
// same parameters in the same order (RFC 3329 §2.3.1).
func Same(a, b []string) bool {
	norm := func(v string) []string {
		p := strings.Split(strings.ToLower(v), ";")
		for i, s := range p {
			k, val, _ := strings.Cut(s, "=")
			p[i] = strings.TrimSpace(k) + "=" + strings.TrimSpace(val)
		}
		slices.Sort(p[1:])
		return p
	}
	return slices.EqualFunc(a, b, func(x, y string) bool { return slices.Equal(norm(x), norm(y)) })
}

// Parse reads the values of a Security-* header and returns the ESP transport
// mode mechanisms in the order given. Others are skipped. A broken ipsec-3gpp
// mechanism is an error.
func Parse(values []string) ([]Mechanism, error) {
	var out []Mechanism
	for _, v := range values {
		parts := strings.Split(v, ";")
		if !strings.EqualFold(strings.TrimSpace(parts[0]), "ipsec-3gpp") {
			continue
		}
		p := map[string]string{}
		for _, s := range parts[1:] {
			k, val, ok := strings.Cut(s, "=")
			k = strings.ToLower(strings.TrimSpace(k))
			if _, dup := p[k]; !ok || dup {
				return nil, fmt.Errorf("security mechanism: bad parameter %q", s)
			}
			p[k] = strings.ToLower(strings.TrimSpace(val))
		}
		// Annex H: prot defaults to esp, mod to trans, ealg to null.
		if prot, ok := p["prot"]; ok && prot != "esp" {
			continue
		}
		if mod, ok := p["mod"]; ok && mod != "trans" {
			continue
		}
		m := Mechanism{Suite: Suite{p["alg"], p["ealg"]}}
		if m.Alg == "" {
			return nil, errors.New("security mechanism: no alg")
		}
		if _, ok := p["ealg"]; !ok {
			m.EAlg = "null"
		}
		for _, f := range []struct {
			name string
			to   *uint32
		}{{"spi-c", &m.SPIC}, {"spi-s", &m.SPIS}} {
			n, err := strconv.ParseUint(p[f.name], 10, 32)
			if err != nil {
				return nil, fmt.Errorf("security mechanism: bad %s", f.name)
			}
			*f.to = uint32(n)
		}
		for _, f := range []struct {
			name string
			to   *uint16
		}{{"port-c", &m.PortC}, {"port-s", &m.PortS}} {
			n, err := strconv.ParseUint(p[f.name], 10, 16)
			if err != nil || n == 0 {
				return nil, fmt.Errorf("security mechanism: bad %s", f.name)
			}
			*f.to = uint16(n)
		}
		out = append(out, m)
	}
	return out, nil
}

// Select returns the phone's mechanism for the first of our suites that it also
// offers. TS 33.203 §7.2: our order decides.
func Select(ours []Suite, offered []Mechanism) (Mechanism, error) {
	for _, s := range ours {
		for _, m := range offered {
			if m.Suite == s && s.Supported() {
				return m, m.check()
			}
		}
	}
	return Mechanism{}, ErrNone
}

// Shared returns those of our suites that were also offered, in our order.
func Shared(ours []Suite, offered []Mechanism) (out []Suite) {
	for _, s := range ours {
		if s.Supported() && slices.ContainsFunc(offered, func(m Mechanism) bool { return m.Suite == s }) {
			out = append(out, s)
		}
	}
	return out
}

// check applies the phone-side rules of TS 33.203 §7.1.
func (m Mechanism) check() error {
	for _, p := range []uint16{m.PortC, m.PortS} {
		if p == 5060 || p == 5061 {
			return errors.New("protected port is a standard SIP port")
		}
	}
	// RFC 4303 §2.1 — SPI 1-255 are reserved and 0 must not be sent.
	if m.SPIC < 256 || m.SPIS < 256 {
		return errors.New("reserved SPI")
	}
	if m.SPIC == m.SPIS || m.PortC == m.PortS {
		return errors.New("SPIs and ports must differ") // §7.2: two unique of each
	}
	return nil
}

// String writes the mechanism as in TS 33.203 Annex H. prot and mod are left
// out: their defaults are esp and trans.
func (m Mechanism) String() string {
	return fmt.Sprintf("ipsec-3gpp;alg=%s;ealg=%s;spi-c=%d;spi-s=%d;port-c=%d;port-s=%d",
		m.Alg, m.EAlg, m.SPIC, m.SPIS, m.PortC, m.PortS)
}

// salt is TS 33.203 Annex I: the last 32 bits of the KDF of TS 33.220 Annex B.
func salt(ck, ik []byte, fc byte, p0 string) []byte {
	h := hmac.New(sha256.New, append(append([]byte(nil), ck...), ik...))
	h.Write([]byte{fc})
	h.Write([]byte(p0))
	h.Write([]byte{0, byte(len(p0))})
	return h.Sum(nil)[28:]
}

// Keys returns the ESP keys for s. ck and ik are CK_IM and IK_IM.
// TS 33.203 Annex I. AES-GCM and AES-GMAC have one key with the salt at its end:
// GCM in enc, GMAC in integ. The other key is nil. enc is nil for null.
func Keys(s Suite, ck, ik []byte) (integ, enc []byte, err error) {
	if !s.Supported() {
		return nil, nil, ErrNone
	}
	if len(ck) != 16 || len(ik) != 16 {
		return nil, nil, errors.New("CK and IK must be 128 bits")
	}
	switch {
	case s.EAlg == "aes-gcm":
		return nil, append(append([]byte(nil), ck...), salt(ck, ik, 0x59, "AES_GCM_SALT")...), nil
	case s.Alg == "aes-gmac":
		return append(append([]byte(nil), ik...), salt(ck, ik, 0x58, "AES_GMAC_SALT")...), nil, nil
	}
	// Annex I — IK_ESP is IK_IM followed by 32 zero bits.
	integ = append(append(make([]byte, 0, 20), ik...), 0, 0, 0, 0)
	if s.EAlg == "aes-cbc" {
		enc = append([]byte(nil), ck...) // Annex I — CK_ESP = CK_IM.
	}
	return integ, enc, nil
}
