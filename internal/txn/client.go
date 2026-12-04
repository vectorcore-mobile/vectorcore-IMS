package txn

import (
	"errors"
	"strings"
	"sync"
	"syscall"
	"time"

	"vectorcore-ims/internal/sip"
	"vectorcore-ims/internal/transport"
)

// Errors given to Callbacks.Failed.
var (
	ErrTimeout = errors.New("txn: no response")
	ErrTooMany = errors.New("txn: too many transactions")
)

// maxUDPRequest: RFC 3261 §18.1.1 — larger requests use TCP when the path MTU
// is unknown.
const maxUDPRequest = 1300

type state int

const (
	trying state = iota // INVITE: Calling
	proceeding
	completed
	confirmed
	accepted
	terminated
)

// Callbacks tell the owner what happened. No lock is held during a call.
type Callbacks struct {
	Response func(*sip.Message)
	Failed   func(error) // timeout or transport error; nothing follows
}

// Client is a client transaction.
type Client struct {
	l      *Layer
	key    string
	req    *sip.Message
	dest   transport.Dest
	timers Timers
	cb     Callbacks
	invite bool

	mu          sync.Mutex
	st          state
	data        []byte
	ack         []byte
	interval    time.Duration
	canFallBack bool        // TCP was chosen only for size
	retry, life *time.Timer // A or E; B, F, D, K or M
}

// Send starts a client transaction. req's top Via must come from Layer.Via.
func (l *Layer) Send(req *sip.Message, dest transport.Dest, timers Timers, cb Callbacks) (*Client, error) {
	v, err := req.TopVia()
	if err != nil {
		return nil, err
	}
	c := &Client{l: l, key: clientKey(v.Branch(), req.Method), req: req, dest: dest, timers: timers, cb: cb,
		invite: req.Method == "INVITE", data: req.Bytes()}
	if dest.Network == "udp" && len(c.data) > maxUDPRequest && !dest.NoDial {
		c.canFallBack = true
		c.useNetwork("tcp")
	}
	l.mu.Lock()
	if len(l.servers)+len(l.clients) >= l.cfg.MaxTransactions || l.clients[c.key] != nil {
		l.mu.Unlock()
		return nil, ErrTooMany
	}
	l.clients[c.key] = c
	l.mu.Unlock()

	c.mu.Lock()
	defer c.mu.Unlock()
	c.life = time.AfterFunc(timers.t64(), c.expired) // B or F
	c.startRetry()
	c.send(c.data)
	return c, nil
}

// useNetwork changes the transport and the Via to match (RFC 3261 §18.1.1).
func (c *Client) useNetwork(network string) {
	c.dest.Network = network
	v, _ := c.req.TopVia()
	v.Transport = map[string]string{"udp": "UDP", "tcp": "TCP"}[network]
	c.req.SetTopVia(&v)
	c.data = c.req.Bytes()
}

// Request returns the request as sent. It must not be changed.
func (c *Client) Request() *sip.Message { return c.req }

// Dest returns where the request was sent.
func (c *Client) Dest() transport.Dest {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.dest
}

func (c *Client) reliable() bool { return c.dest.Network != "udp" }

func (c *Client) startRetry() {
	if !c.reliable() {
		c.interval = c.timers.T1
		c.retry = time.AfterFunc(c.interval, c.retransmit)
	}
}

func (c *Client) send(b []byte) {
	if b != nil {
		c.l.tr.Send(c.dest, b, c.sendFailed)
	}
}

func (c *Client) sendFailed(err error) {
	c.mu.Lock()
	if c.canFallBack && c.st == trying && errors.Is(err, syscall.ECONNREFUSED) {
		// RFC 3261 §18.1.1 — TCP was only used for size and was refused.
		c.canFallBack = false
		c.useNetwork("udp")
		c.startRetry()
		c.send(c.data)
		c.mu.Unlock()
		return
	}
	// In Completed and Accepted the owner already has its answer.
	tell := c.st == trying || c.st == proceeding
	if tell || c.st == completed {
		c.terminate()
	}
	c.mu.Unlock()
	if tell {
		c.cb.Failed(err)
	}
}

func (c *Client) retransmit() {
	c.mu.Lock()
	defer c.mu.Unlock()
	switch {
	case c.st == trying && c.invite:
		c.interval *= 2 // timer A, no cap
	case c.st == trying:
		c.interval = c.timers.next(c.interval) // timer E
	case c.st == proceeding && !c.invite:
		c.interval = c.timers.T2
	default:
		return
	}
	c.send(c.data)
	c.retry.Reset(c.interval)
}

// expired is timers B, F, D, K and M.
func (c *Client) expired() {
	c.mu.Lock()
	tell := c.st == trying || c.st == proceeding
	if tell && c.st == proceeding && c.invite {
		c.mu.Unlock() // timer B only counts in Calling
		return
	}
	c.terminate()
	c.mu.Unlock()
	if tell {
		c.cb.Failed(ErrTimeout)
	}
}

// Destroy ends the transaction without telling the owner (RFC 3261 §9.1).
func (c *Client) Destroy() {
	c.mu.Lock()
	c.terminate()
	c.mu.Unlock()
}

func (c *Client) terminate() {
	if c.st == terminated {
		return
	}
	c.st = terminated
	c.stopTimers()
	c.l.mu.Lock()
	delete(c.l.clients, c.key)
	c.l.mu.Unlock()
}

func (c *Client) stopTimers() {
	if c.retry != nil {
		c.retry.Stop()
	}
	if c.life != nil {
		c.life.Stop()
	}
}

func (c *Client) linger(d time.Duration) {
	c.stopTimers()
	if d == 0 {
		c.terminate()
		return
	}
	c.life = time.AfterFunc(d, c.expired)
}

func (c *Client) receive(m *sip.Message) {
	c.mu.Lock()
	tell := false
	switch final := m.StatusCode >= 200; {
	case c.st == trying || c.st == proceeding:
		tell = true
		switch {
		case !final:
			c.st = proceeding
			if c.invite {
				c.stopTimers()
			}
		case !c.invite:
			c.st = completed
			c.linger(c.unreliable(c.timers.T4)) // K
		case m.StatusCode < 300:
			c.st = accepted
			c.linger(c.timers.t64()) // M, RFC 6026 §7.2
		default:
			c.st = completed
			c.ack = ackFor(c.req, m).Bytes()
			c.send(c.ack)
			c.linger(c.unreliable(c.timers.D))
		}
	case c.st == completed && c.invite && m.StatusCode >= 300:
		c.send(c.ack)
	case c.st == accepted && m.StatusCode >= 200 && m.StatusCode < 300:
		tell = true // another 2xx
	}
	c.mu.Unlock()
	if tell {
		c.cb.Response(m)
	}
}

func (c *Client) unreliable(d time.Duration) time.Duration {
	if c.reliable() {
		return 0
	}
	return d
}

// derive builds the parts that ACK (§17.1.1.3) and CANCEL (§9.1) share.
func derive(req *sip.Message, method string) *sip.Message {
	m := &sip.Message{Method: method, RequestURI: req.RequestURI}
	via, _ := req.TopVia()
	m.Add("Via", via.String())
	for _, name := range []string{"Route", "From", "To", "Call-ID"} {
		for _, h := range req.Headers {
			if strings.EqualFold(h.Name, name) {
				m.Headers = append(m.Headers, h)
			}
		}
	}
	n, _, _ := req.CSeq()
	m.Add("CSeq", itoa(uint64(n))+" "+method)
	m.Add("Max-Forwards", "70") // RFC 3261 §8.1.1.6
	return m
}

func ackFor(req, resp *sip.Message) *sip.Message {
	m := derive(req, "ACK")
	m.Set("To", resp.Get("To"))
	return m
}

// CancelFor builds the CANCEL for an INVITE we sent.
func CancelFor(invite *sip.Message) *sip.Message { return derive(invite, "CANCEL") }
