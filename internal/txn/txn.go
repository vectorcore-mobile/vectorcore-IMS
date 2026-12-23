// Package txn is the SIP transaction layer: RFC 3261 §17 as changed by
// RFC 6026 (Accepted states) and RFC 4320 (non-INVITE responses).
package txn

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"vectorcore-ims/internal/sip"
	"vectorcore-ims/internal/transport"
)

// Timers is one set of timer values. The caller picks the set for each
// transaction, because TS 24.229 §7.7 table 7.7.1 gives different values for
// different legs.
type Timers struct {
	T1, T2, T4 time.Duration
	D          time.Duration // unreliable transports only
}

// Validate checks the set.
func (t Timers) Validate() error {
	if t.T1 <= 0 || t.T2 < t.T1 || t.T4 <= 0 {
		return errors.New("t1 and t4 must be positive and t2 at least t1")
	}
	// RFC 3261 §17.1.1.2 — timer D is at least 32 seconds.
	if t.D < 32*time.Second {
		return errors.New("timer_d must be at least 32s")
	}
	return nil
}

func (t Timers) t64() time.Duration { return 64 * t.T1 }

// next doubles a retransmission interval up to T2.
func (t Timers) next(d time.Duration) time.Duration { return min(2*d, t.T2) }

// Sender is the transport layer.
type Sender interface {
	Send(d transport.Dest, data []byte, fail func(error))
}

// Core is the layer above. Calls come from many goroutines.
type Core interface {
	// Request gets each new request except ACK.
	Request(tx *Server)
	// ACK gets an ACK that does not belong to a non-2xx response.
	ACK(src transport.Source, m *sip.Message)
}

// Config configures a Layer. Every field is required.
type Config struct {
	SentBy          netip.AddrPort                    // put into our Via (RFC 3261 §18.1.1)
	MaxTransactions int                               // server and client together
	ServerTimers    func(src transport.Source) Timers // for a new server transaction
	// Optional. ViaPorts gives the port to name in Via for requests sent from an
	// extra local port. ResponseDest may change where a response goes.
	ViaPorts     map[uint16]uint16
	ResponseDest func(src transport.Source, d transport.Dest) transport.Dest
}

// Layer holds all transactions.
type Layer struct {
	// Dropped counts messages discarded by this layer.
	Dropped atomic.Uint64

	arrivals atomic.Uint64

	cfg  Config
	tr   Sender
	core Core
	log  *slog.Logger

	mu      sync.Mutex
	clients map[string]*Client
	servers map[string]*Server
}

// New creates a Layer.
func New(cfg Config, tr Sender, core Core, log *slog.Logger) (*Layer, error) {
	if !cfg.SentBy.IsValid() || cfg.SentBy.Addr().IsUnspecified() || cfg.MaxTransactions < 1 || cfg.ServerTimers == nil {
		return nil, errors.New("txn: sent-by address, max transactions and server timers are required")
	}
	return &Layer{cfg: cfg, tr: tr, core: core, log: log,
		clients: map[string]*Client{}, servers: map[string]*Server{}}, nil
}

// Count returns the number of live client and server transactions.
func (l *Layer) Count() (clients, servers int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.clients), len(l.servers)
}

// Via returns a Via for a request we send.
func (l *Layer) Via(d transport.Dest, branch string) sip.Via {
	port := l.cfg.SentBy.Port()
	if p, ok := l.cfg.ViaPorts[d.From]; ok {
		port = p
	}
	return sip.Via{Transport: strings.ToUpper(d.Network), Host: l.cfg.SentBy.Addr().String(), Port: int(port),
		Params: sip.Params{{Name: "branch", Value: branch, HasValue: true}}}
}

func (l *Layer) drop(why string) {
	l.Dropped.Add(1)
	l.log.Debug("sip message dropped", "why", why)
}

// HandleSIP implements transport.Handler.
func (l *Layer) HandleSIP(src transport.Source, m *sip.Message) {
	if m.IsRequest() {
		l.request(src, m)
	} else {
		l.response(m)
	}
}

// HandleTruncated implements transport.Handler.
// RFC 3261 §18.3 — a cut-off request gets a 400, a cut-off response is dropped.
func (l *Layer) HandleTruncated(src transport.Source, m *sip.Message) {
	if !m.IsRequest() || m.Method == "ACK" || l.receive(src, m) != nil {
		l.drop("truncated")
		return
	}
	l.RespondStateless(src, m, 400)
}

// RespondStateless answers without a transaction.
func (l *Layer) RespondStateless(src transport.Source, req *sip.Message, code int) {
	via, err := req.TopVia()
	if err != nil || req.Method == "ACK" {
		return
	}
	l.tr.Send(l.respDest(src, via), sip.NewResponse(req, code, sip.NewTag()).Bytes(), func(error) {})
}

// receive marks the top Via with where the request came from.
func (l *Layer) receive(src transport.Source, m *sip.Message) error {
	v, err := m.TopVia()
	if err != nil {
		return err
	}
	ip := src.Remote.Addr().Unmap()
	host, herr := netip.ParseAddr(v.Host)
	rport, has := "", false
	for _, p := range v.Params {
		if strings.EqualFold(p.Name, "rport") {
			rport, has = p.Value, true
		}
	}
	// RFC 3581 §4 — an empty rport is filled in, and received always added.
	fill := has && rport == ""
	if fill {
		v.Params.Set("rport", itoa(uint64(src.Remote.Port())))
	}
	// RFC 3261 §18.2.1
	if fill || herr != nil || host.Unmap() != ip {
		v.Params.Set("received", ip.String())
	} else {
		// A value the sender wrote itself must not steer our responses.
		v.Params.Del("received")
	}
	m.SetTopVia(&v)
	return nil
}

// responseDest follows RFC 3261 §18.2.2 and RFC 3581 §4.
func responseDest(src transport.Source, v sip.Via) transport.Dest {
	port := uint16(5060) // RFC 3261 §18.2.2 default
	if v.Port != 0 {
		port = uint16(v.Port)
	}
	d := transport.Dest{Network: src.Network, Conn: src.Conn, Addr: netip.AddrPortFrom(src.Remote.Addr(), port)}
	if src.Network == "tcp" {
		return d
	}
	if maddr, ok := v.Params.Get("maddr"); ok {
		if a, err := netip.ParseAddr(maddr); err == nil {
			d.Addr = netip.AddrPortFrom(a, port)
			return d
		}
	}
	if r, ok := v.Params.Get("rport"); ok && r == itoa(uint64(src.Remote.Port())) {
		d.Addr = src.Remote
	}
	return d
}

// serverKey follows RFC 3261 §17.2.3. ACK finds its INVITE.
func serverKey(m *sip.Message, method string) (string, error) {
	v, err := m.TopVia()
	if err != nil {
		return "", err
	}
	if method == "ACK" {
		method = "INVITE"
	}
	if b := v.Branch(); strings.HasPrefix(b, sip.BranchCookie) && len(b) > len(sip.BranchCookie) {
		return strings.ToLower(b) + "|" + v.SentBy() + "|" + method, nil
	}
	// Older senders without the cookie. The To tag is left out of the key: the
	// ACK carries the tag from our response, and CSeq already separates
	// requests inside one dialog.
	n, _, err := m.CSeq()
	if err != nil {
		return "", err
	}
	from, err := sip.ParseNameAddr(m.Get("From"))
	if err != nil {
		return "", err
	}
	h := sha256.New()
	for _, s := range []string{m.RequestURI, from.Tag(), m.Get("Call-ID"), v.String()} {
		h.Write([]byte(s))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil)) + "|" + itoa(uint64(n)) + "|" + method, nil
}

func (l *Layer) request(src transport.Source, m *sip.Message) {
	if err := l.receive(src, m); err != nil {
		l.drop("bad Via")
		return
	}
	key, err := serverKey(m, m.Method)
	if err != nil {
		l.RespondStateless(src, m, 400)
		return
	}
	l.mu.Lock()
	tx := l.servers[key]
	if tx == nil && m.Method != "ACK" {
		if len(l.servers)+len(l.clients) >= l.cfg.MaxTransactions {
			l.mu.Unlock()
			l.drop("too many transactions")
			l.RespondStateless(src, m, 503)
			return
		}
		tx = newServer(l, key, src, m)
		l.servers[key] = tx
		l.mu.Unlock()
		tx.start()
		go l.core.Request(tx)
		return
	}
	l.mu.Unlock()
	if tx == nil || m.Method == "ACK" && !tx.ack() {
		go l.core.ACK(src, m)
	} else if m.Method != "ACK" {
		tx.retransmit()
	}
}

func (l *Layer) sentBy(v sip.Via) bool {
	if v.SentBy() == l.Via(transport.Dest{}, "").SentBy() {
		return true
	}
	for from := range l.cfg.ViaPorts {
		if v.SentBy() == l.Via(transport.Dest{From: from}, "").SentBy() {
			return true
		}
	}
	return false
}

// respDest is where a response to a request from src goes.
func (l *Layer) respDest(src transport.Source, v sip.Via) transport.Dest {
	d := responseDest(src, v)
	if l.cfg.ResponseDest != nil {
		d = l.cfg.ResponseDest(src, d)
	}
	return d
}

// FindInvite returns the INVITE transaction a CANCEL is for (RFC 3261 §9.2).
func (l *Layer) FindInvite(cancel *sip.Message) *Server {
	key, err := serverKey(cancel, "INVITE")
	if err != nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.servers[key]
}

// clientKey follows RFC 3261 §17.1.3.
func clientKey(branch, method string) string { return strings.ToLower(branch) + "|" + method }

func (l *Layer) response(m *sip.Message) {
	v, err := m.TopVia()
	// RFC 3261 §18.1.2 — a response with someone else's sent-by is discarded.
	if err != nil || !l.sentBy(v) {
		l.drop("response is not ours")
		return
	}
	_, method, err := m.CSeq()
	if err != nil {
		l.drop("bad CSeq")
		return
	}
	l.mu.Lock()
	tx := l.clients[clientKey(v.Branch(), method)]
	l.mu.Unlock()
	if tx == nil {
		l.drop("no transaction for response") // RFC 6026 §7.3
		return
	}
	tx.receive(m)
}

func itoa(n uint64) string { return strconv.FormatUint(n, 10) }
