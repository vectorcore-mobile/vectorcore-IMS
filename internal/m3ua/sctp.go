package m3ua

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/ishidawataru/sctp"
)

// maxRead bounds one read. An MTP3 signalling information field is at most 272
// octets (Q.703 §2.3.8) and an MTP3b one 4091 (Q.2210); 64 KiB holds any M3UA
// message carrying either with room to spare.
const maxRead = 1 << 16

// conn is one SCTP association to an SGP.
type conn interface {
	read(b []byte) (n int, stream uint16, err error)
	write(b []byte, stream uint16) error
	outStreams() uint16
	close() error
}

type sctpConn struct {
	c        *sctp.SCTPConn
	ostreams uint16
}

func (s *sctpConn) read(b []byte) (int, uint16, error) {
	n, info, err := s.c.SCTPRead(b)
	if err != nil {
		return 0, 0, err
	}
	if n >= len(b) {
		return 0, 0, fmt.Errorf("message of %d octets or more", len(b))
	}
	var stream uint16
	if info != nil {
		stream = info.Stream
	}
	return n, stream, nil
}

func (s *sctpConn) write(b []byte, stream uint16) error {
	// A new SndRcvInfo per call: SCTPWrite changes it while sending.
	_, err := s.c.SCTPWrite(b, &sctp.SndRcvInfo{Stream: stream, PPID: PPID})
	return err
}

func (s *sctpConn) outStreams() uint16 { return s.ostreams }
func (s *sctpConn) close() error       { return s.c.Close() }

// dial opens an association. local may be empty: then the address the route to
// the first remote address uses, so that the association does not offer every
// address of the host. streams is the number of streams asked for each way.
func dial(remote []netip.Addr, port uint16, local []netip.Addr, localPort uint16, streams uint16, timeout time.Duration) (conn, error) {
	if len(remote) == 0 {
		return nil, errors.New("no remote address")
	}
	raddr := &sctp.SCTPAddr{Port: int(port)}
	for _, a := range remote {
		raddr.IPAddrs = append(raddr.IPAddrs, net.IPAddr{IP: a.AsSlice()})
	}
	laddr := &sctp.SCTPAddr{Port: int(localPort)}
	for _, a := range local {
		laddr.IPAddrs = append(laddr.IPAddrs, net.IPAddr{IP: a.AsSlice()})
	}
	if len(local) == 0 {
		ip, err := routeAddr(remote[0])
		if err != nil {
			return nil, err
		}
		laddr.IPAddrs = []net.IPAddr{{IP: ip}}
	}
	init := sctp.InitMsg{NumOstreams: streams, MaxInstreams: streams}
	type result struct {
		c   *sctp.SCTPConn
		err error
	}
	ch := make(chan result, 1)
	go func() {
		c, err := sctp.DialSCTPExt("sctp", laddr, raddr, init)
		ch <- result{c, err}
	}()
	select {
	case r := <-ch:
		if r.err != nil {
			return nil, r.err
		}
		if err := r.c.SubscribeEvents(sctp.SCTP_EVENT_DATA_IO); err != nil {
			_ = r.c.Close()
			return nil, fmt.Errorf("ask for stream numbers: %w", err)
		}
		st, err := r.c.GetStatus()
		if err != nil {
			_ = r.c.Close()
			return nil, fmt.Errorf("read association status: %w", err)
		}
		return &sctpConn{c: r.c, ostreams: st.Ostreams}, nil
	case <-time.After(timeout):
		// The library cannot cancel a dial; close it if it succeeds late.
		go func() {
			if r := <-ch; r.err == nil {
				_ = r.c.Close()
			}
		}()
		return nil, fmt.Errorf("timeout after %s", timeout)
	}
}

func routeAddr(remote netip.Addr) (net.IP, error) {
	// A connected UDP socket picks the route; nothing is sent.
	c, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(netip.AddrPortFrom(remote, 9)))
	if err != nil {
		return nil, fmt.Errorf("local address toward %s: %w", remote, err)
	}
	defer c.Close()
	a, ok := c.LocalAddr().(*net.UDPAddr)
	if !ok {
		return nil, errors.New("no local address")
	}
	return a.IP, nil
}
