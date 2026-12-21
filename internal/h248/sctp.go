package h248

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"

	"github.com/ishidawataru/sctp"
	"golang.org/x/sys/unix"
)

// H.248.4 §1 — "SCTP payload protocol identifier shall be 7"; commands go to
// port 2944 for the text encoding.
const (
	PPID     = 7
	TextPort = 2944
)

// maxRead bounds one received message. TS 29.332 table A.10/1 allows ten
// transactions in a message; with SDP in each, a few KiB is typical. 64 KiB
// leaves plenty of room and keeps a peer from making us hold more.
const maxRead = 1 << 16

// conn is one SCTP association with a gateway.
type conn interface {
	read(b []byte) (n int, stream uint16, err error)
	write(b []byte, stream uint16) error
	remote() []netip.Addr
	close() error
}

type sctpConn struct{ c *sctp.SCTPConn }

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
	_, err := s.c.SCTPWrite(b, &sctp.SndRcvInfo{Stream: stream, PPID: PPID})
	return err
}

func (s *sctpConn) remote() []netip.Addr {
	a, ok := s.c.RemoteAddr().(*sctp.SCTPAddr)
	if !ok || a == nil {
		return nil
	}
	var l []netip.Addr
	for _, ip := range a.IPAddrs {
		if v, ok := netip.AddrFromSlice(ip.IP); ok {
			l = append(l, v.Unmap())
		}
	}
	return l
}

func (s *sctpConn) close() error { return s.c.Close() }

type listener interface {
	accept() (conn, error)
	close() error
}

// sctpListener waits for an association with poll(2) on the socket and a
// pipe: on Linux neither closing nor shutting down a listening SCTP socket
// wakes a blocked accept, so close writes to the pipe instead. Accept is
// called from one goroutine at a time.
type sctpListener struct {
	l      *sctp.SCTPListener
	fd     int
	wake   [2]int
	closed sync.Once
	done   bool // accept saw the wake-up and closed the pipe
}

func (s *sctpListener) accept() (conn, error) {
	if s.done {
		return nil, net.ErrClosed
	}
	for {
		p := []unix.PollFd{{Fd: int32(s.fd), Events: unix.POLLIN}, {Fd: int32(s.wake[0]), Events: unix.POLLIN}}
		if _, err := unix.Poll(p, -1); err != nil {
			if err == unix.EINTR {
				continue
			}
			return nil, err
		}
		if p[1].Revents != 0 {
			// Only accept polls the pipe, one call at a time: safe to close.
			s.done = true
			_ = unix.Close(s.wake[0])
			_ = unix.Close(s.wake[1])
			return nil, net.ErrClosed
		}
		if p[0].Revents != 0 {
			break
		}
	}
	c, err := s.l.AcceptSCTP()
	if err != nil {
		return nil, err
	}
	// Ask for the stream of each message: replies go back on it.
	if err := c.SubscribeEvents(sctp.SCTP_EVENT_DATA_IO); err != nil {
		_ = c.Close()
		return nil, fmt.Errorf("ask for stream numbers: %w", err)
	}
	return &sctpConn{c}, nil
}

func (s *sctpListener) close() error {
	var err error
	s.closed.Do(func() {
		_, _ = unix.Write(s.wake[1], []byte{0})
		err = s.l.Close()
	})
	return err
}

// listen opens the SCTP endpoint gateways connect to. TS 29.332 table A.12/1:
// "the MGW shall always be the node to perform the "Initiation"".
func listen(addrs []netip.Addr, port uint16, streams uint16) (listener, error) {
	if len(addrs) == 0 {
		return nil, errors.New("no listen address")
	}
	la := &sctp.SCTPAddr{Port: int(port)}
	for _, a := range addrs {
		la.IPAddrs = append(la.IPAddrs, net.IPAddr{IP: a.AsSlice()})
	}
	l, err := sctp.ListenSCTPExt("sctp", la, sctp.InitMsg{NumOstreams: streams, MaxInstreams: streams})
	if err != nil {
		return nil, err
	}
	s := &sctpListener{l: l, fd: -1}
	rc, err := l.SyscallConn()
	if err == nil {
		err = rc.Control(func(fd uintptr) { s.fd = int(fd) })
	}
	if err == nil {
		err = unix.Pipe2(s.wake[:], unix.O_CLOEXEC)
	}
	if err != nil {
		_ = l.Close()
		return nil, err
	}
	return s, nil
}
