package b2bua

import (
	"strings"
	"time"

	"vectorcore-ims/internal/sip"
	"vectorcore-ims/internal/txn"
)

// Drop, returned by Handler.Relay for a provisional response, keeps it from
// the A leg. One that must be reliable there is sent anyway.
const Drop = -1

// Maker is a Handler that also sees the messages made here rather than
// relayed: a final response of ours to the A leg's first request, a BYE, a
// CANCEL, and the 200 to a BYE. in is the message that caused it, or nil.
type Maker interface {
	Made(c *Call, in, out *sip.Message, toward *Leg)
}

// Hold answers an INVITE here before the B leg's INVITE is sent, with a
// reliable 183 (RFC 3262), so that a caller whose preconditions are not met
// (RFC 3312) can meet them first. The caller must support 100rel.
type Hold struct {
	// First fills in the 183. A code of 300 or more refuses the INVITE.
	First func(c *Call, req, out *sip.Message) int
	// Request fills in the 200 to a PRACK or an UPDATE. A code of 300 or
	// more is sent instead. ready: the B leg's INVITE may go out now.
	Request func(c *Call, req, out *sip.Message) (code int, ready bool)
}

func (c *Call) made(in, out *sip.Message, toward *Leg) {
	if h, ok := c.e.h.(Maker); ok {
		h.Made(c, in, out, toward)
	}
}

// reply answers the A leg's first request from here.
func (c *Call) reply(code int, in *sip.Message) {
	out := sip.NewResponse(c.tx.Req, code, c.tx.Tag)
	c.made(in, out, c.aLeg())
	c.tx.Respond(out)
}

// replyBye answers a BYE, which is never relayed back and forth.
func (c *Call) replyBye(tx *txn.Server, from *Leg) {
	out := sip.NewResponse(tx.Req, 200, tx.Tag)
	c.made(tx.Req, out, from)
	tx.Respond(out)
}

// After runs f on the call's goroutine after d, unless the call has ended.
func (c *Call) After(d time.Duration, f func()) *time.Timer { return c.after(d, f) }

// Provisional sends the A leg a provisional response made here, not a
// reliable one. Only from the call's goroutine (Relay, After).
func (c *Call) Provisional(code int, edit func(out *sip.Message)) {
	if c.final || c.ended {
		return
	}
	out := c.dialogResponse(code, c.aLeg())
	edit(out)
	c.tx.Respond(out)
}

// dialogResponse is a response to the A leg's INVITE that makes a dialog
// (RFC 3261 §12.1.1).
func (c *Call) dialogResponse(code int, a *Leg) *sip.Message {
	out := sip.NewResponse(c.tx.Req, code, a.LocalTag)
	rr, _ := c.tx.Req.List("Record-Route")
	for _, v := range rr {
		out.Add("Record-Route", v)
	}
	out.Add("Contact", "<"+c.aSide.Contact+">")
	return out
}

func (c *Call) hold() {
	a := c.newALeg(c.tx.Tag)
	c.held, c.holding = a, true
	out := c.dialogResponse(183, a)
	out.Add("Require", "100rel")
	a.nextRSeq = 1
	out.Add("RSeq", "1")
	n, _, _ := c.tx.Req.CSeq()
	a.reliableOut[1] = rseqMap{cseq: n}
	if code := c.d.Hold.First(c, c.tx.Req, out); code >= 300 {
		c.final = true
		c.reply(code, nil)
		c.end("refused by the role")
		return
	}
	c.tx.Respond(out)
	c.reliable[1] = c.retransmit(c.aSide.Timers, func() { c.tx.Respond(out) }, func() {
		// RFC 3262 §3 — no PRACK within 64*T1: a 5xx to the request.
		if !c.final {
			c.final = true
			c.reply(504, nil)
			c.end("no PRACK")
		}
	})
}

// forHeld reports whether a request of the A leg is answered here: anything
// while the B leg has no dialog, and the PRACK for our own 183 later too.
func (c *Call) forHeld(s *Side, m *sip.Message) bool {
	a := c.held
	if a == nil || s != a.Side || m.Get("Call-ID") != a.CallID || tagOf(m.Get("From")) != a.RemoteTag || tagOf(m.Get("To")) != a.LocalTag {
		return false
	}
	if len(c.pairs) == 0 {
		return true
	}
	_, ok := c.heldRAck(m)
	return ok
}

// heldRAck finds the response of ours a PRACK is for.
func (c *Call) heldRAck(m *sip.Message) (uint32, bool) {
	parts := strings.Fields(m.Get("RAck"))
	if m.Method != "PRACK" || len(parts) != 3 {
		return 0, false
	}
	n, err := atoi(parts[0])
	got, ok := c.held.reliableOut[uint32(n)]
	return uint32(n), err == nil && ok && got.pair == nil && parts[1] == itoa(int(got.cseq))
}

func (c *Call) heldRequest(tx *txn.Server) {
	m := tx.Req
	n, _, err := m.CSeq()
	if err != nil {
		tx.Reply(400)
		return
	}
	if n <= c.held.remoteSeq {
		tx.Reply(500) // RFC 3261 §12.2.2
		return
	}
	c.held.remoteSeq = n
	switch m.Method {
	case "BYE":
		c.replyBye(tx, c.held)
		c.cancelled(m)
		return
	case "PRACK":
		rseq, ok := c.heldRAck(m)
		if !ok {
			tx.Reply(481) // RFC 3262 §3
			return
		}
		c.reliable[rseq].stop()
		delete(c.reliable, rseq)
		delete(c.held.reliableOut, rseq)
	case "UPDATE":
	case "INVITE":
		tx.Reply(491)
		return
	default:
		tx.Reply(501) // RFC 3261 §21.5.2: nobody to pass it to yet
		return
	}
	out := sip.NewResponse(m, 200, c.held.LocalTag)
	if m.Method == "UPDATE" {
		if t := remote(m); t != "" {
			c.held.target = t // RFC 3311 §5.2
		}
		out.Add("Contact", "<"+c.aSide.Contact+">")
	}
	code, ready := c.d.Hold.Request(c, m, out)
	if code >= 300 {
		tx.Reply(code)
		return
	}
	tx.Respond(out)
	if ready && c.holding && !c.final {
		c.holding = false
		c.firstRequest()
	}
}
