package transport

import (
	"fmt"
	"net"
	"net/netip"
	"syscall"
)

// Extra adds local ports on the main address, before Start. On server ports UDP
// and TCP are served. From client ports UDP is sent and TCP connections are
// opened. Dest.From selects one.
func (s *Server) Extra(server, client []uint16) error {
	s.extraUDP = map[uint16]*net.UDPConn{}
	at := func(p uint16) netip.AddrPort { return netip.AddrPortFrom(s.Addr().Addr(), p) }
	for _, p := range append(append([]uint16(nil), server...), client...) {
		u, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(at(p)))
		if err != nil {
			s.closeExtra()
			return fmt.Errorf("listen udp: %w", err)
		}
		s.extraUDP[p] = u
	}
	for _, p := range server {
		l, err := net.ListenTCP("tcp", net.TCPAddrFromAddrPort(at(p)))
		if err != nil {
			s.closeExtra()
			return fmt.Errorf("listen tcp: %w", err)
		}
		s.extraTCP = append(s.extraTCP, l)
	}
	return nil
}

func (s *Server) closeExtra() {
	for _, u := range s.extraUDP {
		_ = u.Close()
	}
	for _, l := range s.extraTCP {
		_ = l.Close()
	}
}

// With from 0 the local port is random, never the main SIP port. A peer that
// connects from its own SIP port to ours would otherwise get "address already
// in use" while our connection to it is open: both would be the same four
// numbers (addresses and ports). Lab capture 2026-12-04, Kamailio and an iPhone.
//
// The local address is always our listen address, also with from 0: on a host
// with several addresses the kernel would otherwise choose one by its routes,
// and the peer would see a source it may not trust (and, at an IBCF, an inside
// address on the outside). RFC 3261 §18.1.1 leaves the source address to the
// implementation; we use the address in our Via and Contact.
func (s *Server) dial(remote netip.AddrPort, from uint16) (net.Conn, error) {
	d := net.Dialer{Timeout: s.limits.TCPConnectTimeout,
		LocalAddr: net.TCPAddrFromAddrPort(netip.AddrPortFrom(s.Addr().Addr(), 0))}
	if from != 0 {
		d.LocalAddr = net.TCPAddrFromAddrPort(netip.AddrPortFrom(s.Addr().Addr(), from))
		// Connections to several peers share one local port.
		d.Control = func(_, _ string, c syscall.RawConn) (err error) {
			cerr := c.Control(func(fd uintptr) {
				err = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
			})
			if cerr != nil {
				return cerr
			}
			return err
		}
	}
	return d.Dial("tcp", remote.String())
}
