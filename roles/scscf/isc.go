package scscf

import (
	"bytes"
	"context"
	"encoding/xml"
	"mime/multipart"
	"net/textproto"
	"strconv"
	"strings"
	"time"

	"vectorcore-ims/internal/cx"
	"vectorcore-ims/internal/resolve"
	"vectorcore-ims/internal/sip"
	"vectorcore-ims/internal/transport"
	"vectorcore-ims/internal/txn"
)

// Third-party registration: TS 24.229 §5.4.1.7 and §5.4.1.7A; TS 23.218 §6.3.

// asLink is what a registration keeps for one application server.
type asLink struct {
	// dest is where the AS answered from our first REGISTER. TS 24.229 §5.4.0
	// — stored with the public user identity and the AS URI; later
	// third-party REGISTERs go there (§5.4.1.7, after item l).
	dest    transport.Dest
	known   bool
	callID  string // RFC 3261 §10.2 — one Call-ID per registrar, CSeq rising
	tag     string
	cseq    uint32
	termIOI string // §5.4.1.7 — stored from the AS's response
}

// asRequest is one third-party REGISTER, built while the subscriber is locked
// and sent after.
type asRequest struct {
	sub      *subscriber
	link     *asLink
	server   cx.ApplicationServer
	m        *sip.Message
	resolveU sip.URI // used when link has no address yet
	// reg and in are the registration and the REGISTER that caused this
	// one; life is 0 for a deregistration. For §5.4.1.7 SESSION_TERMINATED.
	reg  *registration
	in   *sip.Message
	life time.Duration
}

// notifyAS returns the third-party REGISTERs for a registration event.
// in is the REGISTER from the UE, or for a deregistration by the network the
// last one received ("as if a equivalent REGISTER request had been received",
// §5.4.1.5); ok is our 200 to it, nil for a deregistration; life is the
// expiration we gave the UE, 0 for a deregistration. Caller holds sub.mu.
func (s *SCSCF) notifyAS(sub *subscriber, reg *registration, in, ok *sip.Message, regType int, life time.Duration, fromUE bool) []asRequest {
	if in == nil {
		return nil
	}
	// TS 23.218 §5.2.1 NOTE 2 — REGISTER is part of the UE-originating case.
	t := trigger{m: in, session: cx.OriginatingRegistered, regType: regType}
	var out []asRequest
	// TS 24.229 §5.4.1.2.2 — for all service profiles of the implicit set, to
	// each AS that matches (NOTE 8: an AS can get one per service profile).
	for _, sv := range reg.services {
		to := toIdentity(sv, reg.public)
		if to == "" {
			continue // TS 23.218 §5.2.1 NOTE 3 — nothing unbarred to register
		}
		for _, f := range sv.filters {
			if !f.registered() || !f.matches(t) {
				continue
			}
			u, err := sip.ParseURI(f.Server.Name)
			if err != nil || !u.IsSIP() {
				s.log.Warn("filter names an unusable application server", "server", f.Server.Name)
				continue
			}
			key := f.Server.Name + "\x00" + to
			link := reg.as[key]
			if link == nil {
				link = &asLink{callID: sip.NewTag(), tag: sip.NewTag()}
				reg.as[key] = link
			}
			link.cseq++
			m := s.asRegister(f.Server, link, to, in, ok, life, fromUE)
			out = append(out, asRequest{sub: sub, link: link, server: f.Server, m: m, resolveU: u, reg: reg, in: in, life: life})
		}
	}
	return out
}

// toIdentity is the To of §5.4.1.7 c): a non-barred public user identity of
// the service profile. As local policy, the one the UE registered when it is
// in the profile and not barred, else the first such of the profile.
func toIdentity(sv service, registered string) string {
	first := ""
	for _, id := range sv.ids {
		if id.Barred || id.WildcardPSI != "" || id.WildcardIMPU != "" {
			continue
		}
		if id.Identity == registered {
			return id.Identity
		}
		if first == "" {
			first = id.Identity
		}
	}
	return first
}

// asRegister builds a third-party REGISTER (§5.4.1.7 a) to j)).
func (s *SCSCF) asRegister(as cx.ApplicationServer, link *asLink, to string, in, ok *sip.Message, life time.Duration, fromUE bool) *sip.Message {
	m := &sip.Message{Method: "REGISTER", RequestURI: as.Name} // a)
	for _, h := range [][2]string{
		{"Max-Forwards", "70"},                             // RFC 3261 §8.1.1.6
		{"From", "<" + s.cfg().Name + ">;tag=" + link.tag}, // b)
		{"To", "<" + to + ">"},                             // c)
		{"Call-ID", link.callID},
		{"CSeq", strconv.FormatUint(uint64(link.cseq), 10) + " REGISTER"},
		{"Contact", "<" + s.cfg().Name + ">"}, // d)
		{"Expires", secs(life)},               // e), f)
	} {
		m.Add(h[0], h[1])
	}
	if fromUE && s.cfg().TrustAS {
		// §5.4.1.7 first paragraph — only to an AS in the trust domain.
		for _, name := range []string{"P-Access-Network-Info", "P-Visited-Network-ID"} {
			for _, h := range in.Headers {
				if strings.EqualFold(h.Name, name) {
					m.Add(name, h.Value)
				}
			}
		}
	}
	if life > 0 {
		// h) — the icid-value received, and a type 3 "orig-ioi" of our
		// network in place of the received one.
		// Not yet: P-Charging-Function-Addresses (i), P-User-Database (j),
		// registration token (l).
		if icid := pcvParam(in.Get("P-Charging-Vector"), "icid-value"); icid != "" {
			v := "icid-value=" + icid
			if ours := s.ioi(ioiType3); ours != "" {
				v += ";orig-ioi=" + ours
			}
			m.Add("P-Charging-Vector", v)
		}
		body, ct := asBody(as, in, ok)
		if ct != "" {
			m.Add("Content-Type", ct)
			m.Body = body
		}
	}
	m.Add("Content-Length", "0") // set from the body when sent
	return m
}

// asBody is §5.4.1.7 g) and §5.4.1.7A: the service information, the
// REGISTER and the 200, as the filter asks; several go in multipart/mixed
// (RFC 2046 §5.1.3, RFC 5621).
func asBody(as cx.ApplicationServer, in, ok *sip.Message) ([]byte, string) {
	type part struct {
		ct   string
		body []byte
	}
	var parts []part
	if as.ServiceInfo != "" {
		// §7.6 — <service-info> in <ims-3gpp version="1">.
		var b bytes.Buffer
		b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n" + `<ims-3gpp version="1"><service-info>`)
		_ = xml.EscapeText(&b, []byte(as.ServiceInfo))
		b.WriteString("</service-info></ims-3gpp>")
		parts = append(parts, part{"application/3gpp-ims+xml", b.Bytes()}) // §7.6.4
	}
	if as.IncludeRequest {
		parts = append(parts, part{"message/sip", in.Bytes()})
	}
	if as.IncludeResponse && ok != nil {
		parts = append(parts, part{"message/sip", ok.Bytes()})
	}
	switch len(parts) {
	case 0:
		return nil, ""
	case 1:
		return parts[0].body, parts[0].ct
	}
	var b bytes.Buffer
	w := multipart.NewWriter(&b)
	for _, p := range parts {
		pw, _ := w.CreatePart(textproto.MIMEHeader{"Content-Type": {p.ct}})
		_, _ = pw.Write(p.body)
	}
	_ = w.Close()
	return b.Bytes(), "multipart/mixed;boundary=" + w.Boundary()
}

// sendAS sends third-party REGISTERs. It runs without the subscriber locked.
func (s *SCSCF) sendAS(list []asRequest) {
	for _, q := range list {
		q.sub.mu.Lock()
		dest, known := q.link.dest, q.link.known
		q.sub.mu.Unlock()
		var dests []transport.Dest
		if known {
			dests = []transport.Dest{dest}
		} else {
			dests = s.resolve(q.resolveU)
		}
		s.ThirdParty.Add(1)
		s.try(q.m, dests, func(r *sip.Message, d transport.Dest) { s.asAnswer(q, r, d) })
	}
}

// resolve returns the addresses for a URI (RFC 3263).
func (s *SCSCF) resolve(u sip.URI) []transport.Dest {
	ctx, cancel := context.WithTimeout(context.Background(), s.cfg().DNSTimeout)
	defer cancel()
	list, err := resolve.URI(ctx, s.dns, u)
	if err != nil {
		s.log.Warn("next hop not found", "host", u.Host, "err", err)
	}
	var out []transport.Dest
	for _, a := range list {
		out = append(out, transport.Dest{Network: a.Network, Addr: a.Addr})
	}
	return out
}

// try sends m to the first address that answers with something other than
// 503 (RFC 3263 §4.3). done gets nil when none answers.
func (s *SCSCF) try(m *sip.Message, dests []transport.Dest, done func(*sip.Message, transport.Dest)) {
	if len(dests) == 0 {
		done(nil, transport.Dest{})
		return
	}
	next := func() { s.try(m, dests[1:], done) }
	out := m.Clone()
	out.Prepend("Via", s.layer.Via(dests[0], sip.NewBranch()).String())
	_, err := s.layer.Send(out, dests[0], s.cfg().Timers, txn.Callbacks{
		Response: func(r *sip.Message) {
			switch {
			case r.StatusCode == 503:
				next()
			case r.StatusCode >= 200:
				done(r, dests[0])
			}
		},
		Failed: func(error) { next() },
	})
	if err != nil {
		next()
	}
}

// asAnswer handles the final response to a third-party REGISTER.
func (s *SCSCF) asAnswer(q asRequest, r *sip.Message, d transport.Dest) {
	code := 0
	if r != nil {
		code = r.StatusCode
		q.sub.mu.Lock()
		if !q.link.known {
			q.link.dest, q.link.known = d, true
		}
		if ioi := pcvParam(r.Get("P-Charging-Vector"), "term-ioi"); ioi != "" {
			q.link.termIOI = ioi
		}
		q.sub.mu.Unlock()
	}
	if code >= 200 && code < 300 {
		s.log.Debug("third-party REGISTER accepted", "server", q.server.Name, "to", q.m.Get("To"))
		return
	}
	s.ThirdPartyFailed.Add(1)
	// §5.4.1.7 — no response, 408 or 5xx: with SESSION_CONTINUED (or none),
	// nothing more. Other failures: §5.4.1.2.3 leaves it to the filter, which
	// says nothing about them, so nothing more either.
	if (code == 0 || code == 408 || code >= 500) && q.server.DefaultHandling == cx.SessionTerminated {
		// §5.4.1.7 — SESSION_TERMINATED: the network-initiated deregistration
		// of §5.4.1.5 (a deregistration's own third-party REGISTER has
		// nothing left to end).
		s.log.Warn("third-party REGISTER failed; SESSION_TERMINATED", "server", q.server.Name, "code", code)
		if q.life > 0 {
			s.asTerminated(q)
		}
		return
	}
	s.log.Warn("third-party REGISTER failed", "server", q.server.Name, "code", code)
}

// pcvParam returns a parameter of a P-Charging-Vector, or "".
func pcvParam(v, name string) string {
	for _, p := range strings.Split(v, ";") {
		n, val, _ := strings.Cut(strings.TrimSpace(p), "=")
		if strings.EqualFold(strings.TrimSpace(n), name) {
			return strings.TrimSpace(val)
		}
	}
	return ""
}
