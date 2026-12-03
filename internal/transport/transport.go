// Package transport receives SIP over UDP and TCP.
package transport

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"vectorcore-ims/internal/sip"
)

// Limits bounds what one sender can use. Every field is required.
type Limits struct {
	MaxMessageBytes   int
	MaxTCPConnections int
	TCPIdleTimeout    time.Duration // also bounds how long one message may take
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
	return errors.Join(errs...)
}

// Source says where a message came from.
type Source struct {
	Network string // "udp" or "tcp"
	Remote  netip.AddrPort
	Local   netip.AddrPort
}

// Handler receives each parsed message.
type Handler func(Source, *sip.Message)

// Counters are totals since start.
type Counters struct {
	UDPMessages, TCPMessages, ParseErrors, TCPRefused atomic.Uint64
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

	wg    sync.WaitGroup
	mu    sync.Mutex
	conns map[net.Conn]struct{}
	down  bool
}

// Listen binds addr on UDP and TCP.
// RFC 3261 §18.2.1 — a server listens on UDP and TCP on the same port.
func Listen(addr netip.AddrPort, limits Limits, h Handler, log *slog.Logger) (*Server, error) {
	if err := limits.Validate(); err != nil {
		return nil, err
	}
	tcp, err := net.ListenTCP("tcp", net.TCPAddrFromAddrPort(addr))
	if err != nil {
		return nil, fmt.Errorf("listen tcp: %w", err)
	}
	// With port 0 (tests) UDP takes the port TCP was given.
	bound := tcp.Addr().(*net.TCPAddr).AddrPort()
	udp, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(bound))
	if err != nil {
		_ = tcp.Close()
		return nil, fmt.Errorf("listen udp: %w", err)
	}
	s := &Server{limits: limits, handle: h, log: log, udp: udp, tcp: tcp, conns: map[net.Conn]struct{}{}}
	s.wg.Go(s.serveUDP)
	s.wg.Go(s.serveTCP)
	return s, nil
}

// Addr returns the bound address.
func (s *Server) Addr() netip.AddrPort { return s.tcp.Addr().(*net.TCPAddr).AddrPort() }

// Close stops listening and ends all connections.
func (s *Server) Close(ctx context.Context) error {
	s.mu.Lock()
	s.down = true
	for c := range s.conns {
		_ = c.Close()
	}
	s.mu.Unlock()
	_ = s.udp.Close()
	_ = s.tcp.Close()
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

func (s *Server) serveUDP() {
	// One extra byte tells a full-size message from a truncated one.
	buf := make([]byte, s.limits.MaxMessageBytes+1)
	local := s.udp.LocalAddr().(*net.UDPAddr).AddrPort()
	for {
		n, from, err := s.udp.ReadFromUDPAddrPort(buf)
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
		if n > s.limits.MaxMessageBytes {
			s.parseError("udp", from, errors.New("message too large"))
			continue
		}
		m, err := sip.ParseDatagram(buf[:n])
		if err != nil {
			// OPEN: RFC 3261 §18.3 — a cut-off request should get a 400. Sent
			// once the transaction layer exists (Milestone 1).
			s.parseError("udp", from, err)
			continue
		}
		s.Counters.UDPMessages.Add(1)
		s.handle(Source{"udp", from, local}, m)
	}
}

func (s *Server) serveTCP() {
	for {
		c, err := s.tcp.AcceptTCP()
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			s.log.Warn("sip tcp accept", "err", err)
			time.Sleep(10 * time.Millisecond) // avoid spinning when out of descriptors
			continue
		}
		s.mu.Lock()
		if s.down || len(s.conns) >= s.limits.MaxTCPConnections {
			s.mu.Unlock()
			s.Counters.TCPRefused.Add(1)
			_ = c.Close()
			continue
		}
		s.conns[c] = struct{}{}
		s.Counters.TCPOpen.Add(1)
		s.wg.Go(func() { s.serveConn(c) })
		s.mu.Unlock()
	}
}

func (s *Server) serveConn(c *net.TCPConn) {
	defer func() {
		_ = c.Close()
		s.mu.Lock()
		delete(s.conns, c)
		s.mu.Unlock()
		s.Counters.TCPOpen.Add(-1)
	}()
	src := Source{"tcp", c.RemoteAddr().(*net.TCPAddr).AddrPort(), c.LocalAddr().(*net.TCPAddr).AddrPort()}
	var buf []byte
	chunk := make([]byte, 4096)
	_ = c.SetReadDeadline(time.Now().Add(s.limits.TCPIdleTimeout))
	for {
		n, err := c.Read(chunk)
		buf = append(buf, chunk[:n]...)
		for {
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
			s.handle(src, m)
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
