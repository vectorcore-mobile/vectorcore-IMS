package rtpengine

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"
)

// maxReply is the largest UDP payload.
const maxReply = 65535

// UDP sends commands over UDP. A command is repeated with the same cookie until
// a reply comes; the server answers a repeat from its memory.
// ref: rtpengine 13.2.1.1 daemon/cookie_cache.c
type UDP struct {
	again time.Duration
	conns map[netip.AddrPort]*udpConn
}

type udpConn struct {
	c *net.UDPConn // connected: the kernel drops datagrams from anyone else

	mu   sync.Mutex
	wait map[string]chan []byte
}

// NewUDP opens one socket for each server.
func NewUDP(servers []netip.AddrPort, retransmit time.Duration) (*UDP, error) {
	u := &UDP{again: retransmit, conns: map[netip.AddrPort]*udpConn{}}
	for _, s := range servers {
		c, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(s))
		if err != nil {
			u.Close()
			return nil, err
		}
		x := &udpConn{c: c, wait: map[string]chan []byte{}}
		u.conns[s] = x
		go x.read()
	}
	return u, nil
}

// Close closes the sockets.
func (u *UDP) Close() {
	for _, x := range u.conns {
		_ = x.c.Close()
	}
}

func (x *udpConn) read() {
	buf := make([]byte, maxReply)
	for {
		n, err := x.c.Read(buf)
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			continue // ICMP: nobody listens there now
		}
		cookie, body, ok := bytes.Cut(buf[:n], []byte{' '})
		if !ok {
			continue
		}
		x.mu.Lock()
		ch := x.wait[string(cookie)]
		delete(x.wait, string(cookie))
		x.mu.Unlock()
		if ch != nil {
			ch <- bytes.Clone(body)
		}
	}
}

// Exchange implements Exchanger.
func (u *UDP) Exchange(ctx context.Context, server netip.AddrPort, payload []byte) ([]byte, error) {
	x := u.conns[server]
	if x == nil {
		return nil, errors.New("rtpengine: unknown server")
	}
	var id [16]byte
	_, _ = rand.Read(id[:])
	cookie := hex.EncodeToString(id[:])
	msg := append([]byte(cookie+" "), payload...)
	ch := make(chan []byte, 1)
	x.mu.Lock()
	x.wait[cookie] = ch
	x.mu.Unlock()
	defer func() {
		x.mu.Lock()
		delete(x.wait, cookie)
		x.mu.Unlock()
	}()
	tick := time.NewTicker(u.again)
	defer tick.Stop()
	for {
		// An error means that nobody listened last time; a repeat may work.
		_, err := x.c.Write(msg)
		if errors.Is(err, net.ErrClosed) {
			return nil, err
		}
		select {
		case r := <-ch:
			return r, nil
		case <-tick.C:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}
