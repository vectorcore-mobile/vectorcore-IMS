// Package transport sends and receives SIP over UDP and TCP.
package transport

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"vectorcore-ims/internal/sip"
	"vectorcore-ims/internal/stun"
)

// Limits bounds what one sender can use. Every field is required.
type Limits struct {
	MaxMessageBytes   int
	MaxTCPConnections int
	TCPIdleTimeout    time.Duration // also bounds how long one message may take
	TCPConnectTimeout time.Duration
	TCPWriteTimeout   time.Duration
	TCPQueue          int // messages waiting on one connection
}

// Validate checks that the limits are set.
func (l Limits) Validate() error {
	var errs []error
	if l.MaxMessageBytes < 1 || l.MaxMessageBytes > 65535 {
		errs = append(errs, errors.New("max_message_bytes must be 1-65535"))
	}
	if l.MaxTCPConnections < 1 {
		errs = append(errs, errors.New("max_tcp_connections must be positive"))
	}
	if l.TCPIdleTimeout <= 0 {
		errs = append(errs, errors.New("tcp_idle_timeout must be positive"))
	}
	if l.TCPConnectTimeout <= 0 || l.TCPWriteTimeout <= 0 {
		errs = append(errs, errors.New("tcp_connect_timeout and tcp_write_timeout must be positive"))
	}
	if l.TCPQueue < 1 {
		errs = append(errs, errors.New("tcp_queue must be positive"))
	}
	return errors.Join(errs...)
}

// Source says where a message came from.
type Source struct {
	Network string // "udp" or "tcp"
	Remote  netip.AddrPort
	Local   netip.AddrPort
	Conn    *Conn // the TCP connection; nil for UDP
}

// Handler receives each parsed message. It must not block.
type Handler interface {
	HandleSIP(Source, *sip.Message)
	// HandleTruncated receives a UDP message cut off inside its body.
	HandleTruncated(Source, *sip.Message)
}

// Counters are totals since start.
type Counters struct {
	UDPMessages, TCPMessages, ParseErrors, TCPRefused atomic.Uint64
	KeepAlives                                        atomic.Uint64 // STUN and CRLF pings answered
	TCPOpen                                           atomic.Int64
}

// Server listens on one address for both UDP and TCP.
type Server struct {
	Counters Counters

	limits Limits
	handle Handler
	log    *slog.Logger
	udp    *net.UDPConn
	tcp    *net.TCPListener
	// Set by Extra, then fixed.
	extraUDP map[uint16]*net.UDPConn
	extraTCP []*net.TCPListener

	wg    sync.WaitGroup
	mu    sync.Mutex
	conns map[*Conn]struct{}
	down  bool
}

// Listen binds addr on UDP and TCP. Nothing is read until Start.
// RFC 3261 §18.2.1 — a server listens on UDP and TCP on the same port.
func Listen(addr netip.AddrPort, limits Limits, log *slog.Logger) (*Server, error) {
	if err := limits.Validate(); err != nil {
		return nil, err
	}
	// With port 0 (tests) UDP takes the port TCP was given. Another socket may
	// hold that UDP port already: then both are tried again on a new port.
	tries := 1
	if addr.Port() == 0 {
		tries = 20
	}
	for i := 1; ; i++ {
		tcp, err := net.ListenTCP("tcp", net.TCPAddrFromAddrPort(addr))
		if err != nil {
			return nil, fmt.Errorf("listen tcp: %w", err)
		}
		bound := tcp.Addr().(*net.TCPAddr).AddrPort()
		udp, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(bound))
		if err != nil {
			_ = tcp.Close()
			if i < tries {
				continue
			}
			return nil, fmt.Errorf("listen udp: %w", err)
		}
		return &Server{limits: limits, log: log, udp: udp, tcp: tcp, conns: map[*Conn]struct{}{}}, nil
	}
}

// Start begins reading. The handler must be ready. Call it once, before any
// Send.
func (s *Server) Start(h Handler) {
	s.handle = h
	s.wg.Go(func() { s.serveUDP(s.udp) })
	s.wg.Go(func() { s.serveTCP(s.tcp, 0) })
	for _, u := range s.extraUDP {
		s.wg.Go(func() { s.serveUDP(u) })
	}
	for _, l := range s.extraTCP {
		s.wg.Go(func() { s.serveTCP(l, l.Addr().(*net.TCPAddr).AddrPort().Port()) })
	}
}

// Addr returns the bound address.
func (s *Server) Addr() netip.AddrPort { return s.tcp.Addr().(*net.TCPAddr).AddrPort() }

// Close stops listening and ends all connections.
func (s *Server) Close(ctx context.Context) error {
	s.mu.Lock()
	s.down = true
	for c := range s.conns {
		c.close()
	}
	s.mu.Unlock()
	_ = s.udp.Close()
	_ = s.tcp.Close()
	s.closeExtra()
	done := make(chan struct{})
	go func() { s.wg.Wait(); close(done) }()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *Server) parseError(network string, remote any, err error) {
	s.Counters.ParseErrors.Add(1)
	s.log.Debug("sip message refused", "network", network, "remote", remote, "err", err)
}

func (s *Server) serveUDP(u *net.UDPConn) {
	// One extra byte tells a full-size message from a truncated one.
	buf := make([]byte, s.limits.MaxMessageBytes+1)
	local := u.LocalAddr().(*net.UDPAddr).AddrPort()
	for {
		n, from, err := u.ReadFromUDPAddrPort(buf)
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			s.log.Warn("sip udp read", "err", err)
			continue
		}
		if len(sip.TrimLeadingCRLF(buf[:n])) == 0 {
			continue // keepalive
		}
		if stun.Looks(buf[:n]) {
			// RFC 5626 §8 — a SIP port also answers STUN keep-alives.
			if reply, err := stun.Answer(buf[:n], from); err == nil {
				s.Counters.KeepAlives.Add(1)
				_, _ = u.WriteToUDPAddrPort(reply, from)
			}
			continue
		}
		if n > s.limits.MaxMessageBytes {
			s.parseError("udp", from, errors.New("message too large"))
			continue
		}
		m, err := sip.ParseDatagram(buf[:n])
		src := Source{Network: "udp", Remote: from, Local: local}
		if err != nil {
			s.parseError("udp", from, err)
			if errors.Is(err, sip.ErrTruncated) {
				s.handle.HandleTruncated(src, m)
			}
			continue
		}
		s.Counters.UDPMessages.Add(1)
		s.handle.HandleSIP(src, m)
	}
}

func (s *Server) serveTCP(l *net.TCPListener, from uint16) {
	for {
		c, err := l.AcceptTCP()
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			s.log.Warn("sip tcp accept", "err", err)
			time.Sleep(10 * time.Millisecond) // avoid spinning when out of descriptors
			continue
		}
		remote := c.RemoteAddr().(*net.TCPAddr).AddrPort()
		conn := s.newConn(remote, from, c)
		if conn == nil {
			s.Counters.TCPRefused.Add(1)
			_ = c.Close()
		}
	}
}

func (s *Server) serveConn(conn *Conn, c net.Conn) {
	defer conn.close()
	src := Source{Network: "tcp", Remote: conn.remote, Local: c.LocalAddr().(*net.TCPAddr).AddrPort(), Conn: conn}
	var buf []byte
	chunk := make([]byte, 4096)
	_ = c.SetReadDeadline(time.Now().Add(s.limits.TCPIdleTimeout))
	for {
		n, err := c.Read(chunk)
		if errors.Is(err, os.ErrDeadlineExceeded) && conn.keep.Load() && len(sip.TrimLeadingCRLF(buf)) == 0 {
			// Kept open between messages; a message that is under way still
			// has to arrive in time.
			_ = c.SetReadDeadline(time.Now().Add(s.limits.TCPIdleTimeout))
			continue
		}
		buf = append(buf, chunk[:n]...)
		for {
			// RFC 5626 §4.4.1 — a double CRLF between messages is a ping; the
			// answer is a single CRLF.
			if b := sip.TrimLeadingCRLF(buf); len(buf)-len(b) >= 4 && len(b) == 0 {
				buf = buf[:0]
				s.Counters.KeepAlives.Add(1)
				_ = conn.send(outgoing{data: []byte("\r\n"), fail: func(error) {}})
				_ = c.SetReadDeadline(time.Now().Add(s.limits.TCPIdleTimeout))
				break
			}
			m, used, perr := s.next(buf)
			if perr != nil {
				// The stream cannot be resynchronised after a framing error.
				s.parseError("tcp", src.Remote, perr)
				return
			}
			buf = buf[used:]
			if m == nil {
				break
			}
			s.Counters.TCPMessages.Add(1)
			s.handle.HandleSIP(src, m)
			// Only a whole message restarts the timer, so a slow sender cannot
			// hold a connection by trickling bytes.
			_ = c.SetReadDeadline(time.Now().Add(s.limits.TCPIdleTimeout))
		}
		if err != nil {
			if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				s.log.Debug("sip tcp read", "remote", src.Remote, "err", err)
			}
			return
		}
	}
}

// next takes one message off the stream. A nil message means more bytes are
// needed; used then counts skipped CRLFs only.
func (s *Server) next(buf []byte) (*sip.Message, int, error) {
	b := sip.TrimLeadingCRLF(buf)
	skipped := len(buf) - len(b)
	tooBig := errors.New("message too large")
	end := sip.HeaderEnd(b)
	if end < 0 {
		if len(b) > s.limits.MaxMessageBytes {
			return nil, 0, tooBig
		}
		return nil, skipped, nil
	}
	m, n, err := sip.ParseHead(b[:end])
	if err != nil {
		return nil, 0, err
	}
	if end+n > s.limits.MaxMessageBytes {
		return nil, 0, tooBig
	}
	if len(b) < end+n {
		return nil, skipped, nil
	}
	m.Body = append([]byte(nil), b[end:end+n]...)
	return m, skipped + end + n, nil
}
