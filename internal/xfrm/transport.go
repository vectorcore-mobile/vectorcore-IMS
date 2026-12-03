package xfrm

import (
	"errors"
	"fmt"
	"net"
	"slices"
	"syscall"

	"github.com/vishvananda/netlink"
)

// TransportSA is one direction of an ESP transport mode association between
// two address and port pairs, for UDP and TCP. With AEAD, IntKey and EncKey are not used. Otherwise
// integrity is HMAC-SHA-1-96.
type TransportSA struct {
	Src, Dst         net.IP
	SrcPort, DstPort uint16
	SPI              uint32
	Reqid            int // must be unique for each association
	Inbound          bool
	IntKey           []byte
	EncKey           []byte // nil means null encryption
	AEAD             string // "rfc4106(gcm(aes))" or "rfc4543(gcm(aes))"; the key ends with the salt
	AEADKey          []byte
	ReplayWindow     int
	Priority         int
}

func hostNet(ip net.IP) *net.IPNet {
	if v4 := ip.To4(); v4 != nil {
		return &net.IPNet{IP: v4, Mask: net.CIDRMask(32, 32)}
	}
	return &net.IPNet{IP: ip, Mask: net.CIDRMask(128, 128)}
}

func (s TransportSA) state() *netlink.XfrmState {
	crypt := &netlink.XfrmStateAlgo{Name: "ecb(cipher_null)"}
	if s.EncKey != nil {
		crypt = &netlink.XfrmStateAlgo{Name: "cbc(aes)", Key: s.EncKey} // RFC 3602
	}
	st := &netlink.XfrmState{
		Src: s.Src, Dst: s.Dst, Proto: netlink.XFRM_PROTO_ESP, Mode: netlink.XFRM_MODE_TRANSPORT,
		Spi: int(s.SPI), Reqid: s.Reqid, ReplayWindow: s.ReplayWindow,
		Auth:  &netlink.XfrmStateAlgo{Name: "hmac(sha1)", Key: s.IntKey, TruncateLen: 96}, // RFC 2404
		Crypt: crypt,
	}
	if s.AEAD != "" {
		// RFC 4106 §4, RFC 4543 §3.2 — 16 octet ICV.
		st.Auth, st.Crypt, st.Aead = nil, nil, &netlink.XfrmStateAlgo{Name: s.AEAD, Key: s.AEADKey, ICVLen: gcmICVLenBits}
	}
	return st
}

// policies returns one policy for UDP and one for TCP, which share the SA
// (TS 33.203 §7.1, selectors).
func (s TransportSA) policies() []*netlink.XfrmPolicy {
	dir := netlink.XFRM_DIR_OUT
	if s.Inbound {
		dir = netlink.XFRM_DIR_IN
	}
	var out []*netlink.XfrmPolicy
	for _, proto := range []int{syscall.IPPROTO_UDP, syscall.IPPROTO_TCP} {
		out = append(out, &netlink.XfrmPolicy{
			Src: hostNet(s.Src), Dst: hostNet(s.Dst), Proto: netlink.Proto(proto),
			SrcPort: int(s.SrcPort), DstPort: int(s.DstPort), Dir: dir, Priority: s.Priority,
			Tmpls: []netlink.XfrmPolicyTmpl{{Src: s.Src, Dst: s.Dst, Proto: netlink.XFRM_PROTO_ESP,
				Mode: netlink.XFRM_MODE_TRANSPORT, Spi: int(s.SPI), Reqid: s.Reqid}},
		})
	}
	return out
}

func (s TransportSA) valid() error {
	if (s.Src.To4() == nil) != (s.Dst.To4() == nil) || s.SrcPort == 0 || s.DstPort == 0 || s.SPI < 256 ||
		s.Reqid == 0 || s.AEAD != "" && len(s.AEADKey) != 20 || s.AEAD == "" && (len(s.IntKey) != 20 || s.EncKey != nil && len(s.EncKey) != 16) || s.ReplayWindow <= 0 || s.Priority <= 0 {
		return errors.New("xfrm: incomplete transport SA")
	}
	return nil
}

// AddTransport installs every SA, or none of them.
func AddTransport(list []TransportSA) error {
	for _, s := range list {
		if err := s.valid(); err != nil {
			return err
		}
	}
	var undo []func() error
	fail := func(err error) error {
		for i := len(undo) - 1; i >= 0; i-- {
			err = errors.Join(err, undo[i]())
		}
		return err
	}
	for _, s := range list {
		st := s.state()
		// Add fails if the SA exists, so another program's SA is never replaced.
		if err := netlink.XfrmStateAdd(st); err != nil {
			return fail(fmt.Errorf("xfrm: add SA %#x: %w", s.SPI, err))
		}
		undo = append(undo, func() error { return netlink.XfrmStateDel(st) })
		for _, p := range s.policies() {
			if err := netlink.XfrmPolicyAdd(p); err != nil {
				return fail(fmt.Errorf("xfrm: add policy for SA %#x: %w", s.SPI, err))
			}
			undo = append(undo, func() error { return netlink.XfrmPolicyDel(p) })
		}
	}
	return nil
}

// RemoveTransport removes every SA. It keeps going after an error.
func RemoveTransport(list []TransportSA) error {
	var errs []error
	for _, s := range list {
		for _, p := range s.policies() {
			if err := netlink.XfrmPolicyDel(p); err != nil && !errors.Is(err, syscall.ENOENT) {
				errs = append(errs, err)
			}
		}
		if err := netlink.XfrmStateDel(s.state()); err != nil && !errors.Is(err, syscall.ESRCH) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// FlushTransport removes transport policies, and their SAs, that use one of our
// ports at our address: what a crash left behind. Others are not touched.
func FlushTransport(local net.IP, ports []uint16) error {
	family := netlink.FAMILY_V6
	if local.To4() != nil {
		family = netlink.FAMILY_V4
	}
	list, err := netlink.XfrmPolicyList(family)
	if err != nil {
		return err
	}
	var errs []error
	for _, p := range list {
		addr, port := p.Src, p.SrcPort
		if p.Dir == netlink.XFRM_DIR_IN {
			addr, port = p.Dst, p.DstPort
		}
		if addr == nil || !addr.IP.Equal(local) || !slices.Contains(ports, uint16(port)) || len(p.Tmpls) != 1 || p.Tmpls[0].Mode != netlink.XFRM_MODE_TRANSPORT {
			continue
		}
		t := p.Tmpls[0]
		if err := netlink.XfrmPolicyDel(&p); err != nil {
			errs = append(errs, err)
		}
		err := netlink.XfrmStateDel(&netlink.XfrmState{Src: t.Src, Dst: t.Dst, Proto: t.Proto, Mode: t.Mode, Spi: t.Spi})
		if err != nil && !errors.Is(err, syscall.ESRCH) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
