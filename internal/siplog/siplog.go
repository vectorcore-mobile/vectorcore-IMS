// Package siplog logs every SIP message that arrives or leaves. It sits between
// the sockets and the layers above.
package siplog

import (
	"log/slog"
	"sync/atomic"

	"vectorcore-ims/internal/sip"
	"vectorcore-ims/internal/transport"
	"vectorcore-ims/internal/txn"
)

// SIPLog logs messages. Normal lines hold no subscriber identities. With Trace
// the whole message is logged too, which does hold them; keys and digest
// answers are removed. Trace may be changed while messages pass.
type SIPLog struct {
	Log   *slog.Logger
	Trace atomic.Bool
	Next  transport.Handler
	Out   txn.Sender
}

func (l *SIPLog) line(dir, network, remote string, m *sip.Message) {
	a := []any{"dir", dir, "network", network, "remote", remote, "method", m.Method, "status", m.StatusCode,
		"cseq", m.Get("CSeq"), "call_id", m.Get("Call-ID"), "body_bytes", len(m.Body)}
	if l.Trace.Load() {
		a = append(a, "text", traceText(m))
	}
	l.Log.Info("sip", a...)
}

// traceText is the message without keys and digest answers (TS 33.203 §6.1).
func traceText(m *sip.Message) string {
	c := m.Clone()
	for _, h := range []string{"WWW-Authenticate", "Proxy-Authenticate", "Authorization", "Proxy-Authorization", "Authentication-Info"} {
		c.MapHeader(h, func(v string) string {
			if v = sip.DigestWithout(v, "ck", "ik", "response", "rspauth", "nextnonce"); v == "" {
				return "(not shown)"
			}
			return v
		})
	}
	return string(c.Bytes())
}

// HandleSIP implements transport.Handler.
func (l *SIPLog) HandleSIP(src transport.Source, m *sip.Message) {
	l.line("in", src.Network, src.Remote.String(), m)
	l.Next.HandleSIP(src, m)
}

// HandleTruncated implements transport.Handler.
func (l *SIPLog) HandleTruncated(src transport.Source, m *sip.Message) {
	l.Log.Warn("sip message cut short", "network", src.Network, "remote", src.Remote, "method", m.Method)
	l.Next.HandleTruncated(src, m)
}

// Send implements txn.Sender.
func (l *SIPLog) Send(d transport.Dest, data []byte, fail func(error)) {
	if m, err := sip.ParseDatagram(data); err == nil {
		l.line("out", d.Network, d.Addr.String(), m)
	}
	l.Out.Send(d, data, func(err error) {
		l.Log.Warn("sip send failed", "network", d.Network, "remote", d.Addr, "err", err)
		if fail != nil {
			fail(err)
		}
	})
}
