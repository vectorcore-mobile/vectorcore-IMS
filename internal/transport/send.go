package transport

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// Dest says where to send a message. A TCP message uses Conn while that is
// open, otherwise any open connection to Addr, otherwise a new one
// (RFC 3261 §18.1.1, §18.2.2).
type Dest struct {
	Network string // "udp" or "tcp"
	Addr    netip.AddrPort
	Conn    *Conn
	From    uint16 // extra local port to send from; 0 is the main one
	// NoDial never opens a TCP connection: Conn or another open one is used.
	// A peer behind a NAT cannot be reached by a new connection.
	NoDial bool
}

// Errors from Send.
var (
	ErrClosed    = errors.New("sip transport: connection closed")
	ErrQueueFull = errors.New("sip transport: send queue full")
	ErrTooMany   = errors.New("sip transport: too many connections")
)

type outgoing struct {
	data []byte
	fail func(error)
}

// Conn is one TCP connection. Its own goroutine connects and writes, so a slow
// peer never holds up anyone else.
type Conn struct {
	s      *Server
	remote netip.AddrPort
	from   uint16 // extra local port, or 0
	queue  chan outgoing
	done   chan struct{}
	once   sync.Once
	mu     sync.Mutex // also guards sends on queue against close
	nc     net.Conn
	err    error
	keep   atomic.Bool // not closed for being idle
}

// KeepOpen stops the connection from being closed for being idle. It still
// closes when the peer closes it or a message takes too long.
func (c *Conn) KeepOpen() { c.keep.Store(true) }

// newConn registers a connection. nc is nil when it must be dialled first.
// It returns nil when the server is closed or full.
func (s *Server) newConn(remote netip.AddrPort, from uint16, nc net.Conn) *Conn {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.newConnLocked(remote, from, nc)
}

func (s *Server) newConnLocked(remote netip.AddrPort, from uint16, nc net.Conn) *Conn {
	if s.down || len(s.conns) >= s.limits.MaxTCPConnections {
		return nil
	}
	c := &Conn{s: s, remote: remote, from: from, nc: nc, queue: make(chan outgoing, s.limits.TCPQueue), done: make(chan struct{})}
	s.conns[c] = struct{}{}
	s.Counters.TCPOpen.Add(1)
	s.wg.Go(c.run)
	return c
}

func (c *Conn) run() {
	if c.nc == nil {
		nc, err := c.s.dial(c.remote, c.from)
		if err != nil {
			c.fail(err)
			return
		}
		c.mu.Lock()
		select {
		case <-c.done:
			_ = nc.Close()
		default:
			c.nc = nc
		}
		c.mu.Unlock()
		if c.nc == nil {
			return
		}
	}
	c.s.wg.Go(func() { c.s.serveConn(c, c.nc) })
	for {
		select {
		case <-c.done:
			return
		case m := <-c.queue:
			_ = c.nc.SetWriteDeadline(time.Now().Add(c.s.limits.TCPWriteTimeout))
			if _, err := c.nc.Write(m.data); err != nil {
				c.fail(err)
				m.fail(err)
				return
			}
		}
	}
}

func (c *Conn) close() { c.fail(ErrClosed) }

// fail ends the connection and reports err for everything still queued.
func (c *Conn) fail(err error) {
	c.once.Do(func() {
		c.s.Counters.TCPOpen.Add(-1)
		c.mu.Lock()
		c.err = err
		close(c.done)
		if c.nc != nil {
			_ = c.nc.Close()
		}
		var lost []outgoing
		for len(c.queue) > 0 {
			select {
			case m := <-c.queue:
				lost = append(lost, m)
			default:
			}
		}
		c.mu.Unlock()
		// Callers may hold s.mu, and callbacks must not run under any lock.
		go func() {
			c.s.mu.Lock()
			delete(c.s.conns, c)
			c.s.mu.Unlock()
			for _, m := range lost {
				m.fail(err)
			}
		}()
	})
}

func (c *Conn) send(m outgoing) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.err != nil {
		return c.err
	}
	select {
	case c.queue <- m:
		return nil
	default:
		return ErrQueueFull
	}
}

func (c *Conn) open() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.err == nil
}

// Send queues one message and never blocks. fail is called, on another
// goroutine, if the message is known not to have been sent.
func (s *Server) Send(d Dest, data []byte, fail func(error)) {
	err := s.send(d, outgoing{data, fail})
	if err != nil {
		go fail(err)
	}
}

func (s *Server) send(d Dest, m outgoing) error {
	switch d.Network {
	case "udp":
		u := s.udp
		if d.From != 0 {
			if u = s.extraUDP[d.From]; u == nil {
				return fmt.Errorf("sip transport: not listening on port %d", d.From)
			}
		}
		_, err := u.WriteToUDPAddrPort(m.data, d.Addr)
		return err
	case "tcp":
	default:
		return fmt.Errorf("sip transport: unknown network %q", d.Network)
	}
	if d.Conn != nil && d.Conn.open() {
		return d.Conn.send(m)
	}
	s.mu.Lock()
	var c *Conn
	for k := range s.conns {
		if k.remote == d.Addr && k.from == d.From && k.open() {
			c = k
			break
		}
	}
	if c == nil && d.NoDial {
		s.mu.Unlock()
		return ErrClosed
	}
	if c == nil {
		c = s.newConnLocked(d.Addr, d.From, nil)
	}
	s.mu.Unlock()
	if c == nil {
		return ErrTooMany
	}
	return c.send(m)
}
