package diameter

import (
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/ishidawataru/sctp"
)

// Transport names accepted in Config.Transport.
const (
	TransportTCP  = "tcp"
	TransportSCTP = "sctp"
)

// RFC 6733 §2.1, §11.5 — PPID 46 marks clear-text Diameter in SCTP DATA chunks.
const sctpPPIDDiameter = 46

// sctpConn sends every message with the Diameter PPID.
type sctpConn struct{ *sctp.SCTPConn }

func (c sctpConn) Write(b []byte) (int, error) {
	// A new SndRcvInfo per call: SCTPWrite modifies it while sending.
	return c.SCTPWrite(b, &sctp.SndRcvInfo{PPID: sctpPPIDDiameter})
}

type sctpListener struct{ *sctp.SCTPListener }

func (l sctpListener) Accept() (net.Conn, error) {
	c, err := l.SCTPListener.AcceptSCTP()
	if err != nil {
		return nil, err
	}
	return sctpConn{c}, nil
}

// Dial opens a TCP or SCTP connection to addr.
func Dial(transport, addr string, timeout time.Duration) (net.Conn, error) {
	switch transport {
	case TransportTCP:
		return net.DialTimeout("tcp", addr, timeout)
	case TransportSCTP:
		return dialSCTP(addr, timeout)
	}
	return nil, fmt.Errorf("unsupported diameter transport %q", transport)
}

func dialSCTP(addr string, timeout time.Duration) (net.Conn, error) {
	raddr, err := sctp.ResolveSCTPAddr("sctp", addr)
	if err != nil {
		return nil, fmt.Errorf("resolve SCTP address %q: %w", addr, err)
	}
	if len(raddr.IPAddrs) == 0 {
		return nil, fmt.Errorf("SCTP address %q has no IP", addr)
	}
	// Bind to the route-selected address so the association does not advertise
	// every local address.
	laddr, err := sctpLocalAddr(raddr.IPAddrs[0].IP)
	if err != nil {
		return nil, err
	}
	type result struct {
		conn *sctp.SCTPConn
		err  error
	}
	ch := make(chan result, 1)
	go func() {
		c, err := sctp.DialSCTP("sctp", laddr, raddr)
		ch <- result{c, err}
	}()
	select {
	case r := <-ch:
		if r.err != nil {
			return nil, r.err
		}
		return sctpConn{r.conn}, nil
	case <-time.After(timeout):
		// The library cannot cancel a dial; close it if it succeeds late.
		go func() {
			if r := <-ch; r.err == nil {
				_ = r.conn.Close()
			}
		}()
		return nil, fmt.Errorf("dial SCTP %s: timeout after %s", addr, timeout)
	}
}

func sctpLocalAddr(remote net.IP) (*sctp.SCTPAddr, error) {
	// A connected UDP socket picks the route; nothing is sent.
	c, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: remote, Port: 9})
	if err != nil {
		return nil, fmt.Errorf("select SCTP local address for %s: %w", remote, err)
	}
	defer c.Close()
	local, ok := c.LocalAddr().(*net.UDPAddr)
	if !ok {
		return nil, errors.New("no local address for SCTP")
	}
	return &sctp.SCTPAddr{IPAddrs: []net.IPAddr{{IP: local.IP}}}, nil
}

// Listen opens a TCP or SCTP listener on addr.
func Listen(transport, addr string) (net.Listener, error) {
	switch transport {
	case TransportTCP:
		return net.Listen("tcp", addr)
	case TransportSCTP:
		laddr, err := sctp.ResolveSCTPAddr("sctp", addr)
		if err != nil {
			return nil, fmt.Errorf("resolve SCTP listen address %q: %w", addr, err)
		}
		l, err := sctp.ListenSCTP("sctp", laddr)
		if err != nil {
			return nil, err
		}
		return sctpListener{l}, nil
	}
	return nil, fmt.Errorf("unsupported diameter transport %q", transport)
}
