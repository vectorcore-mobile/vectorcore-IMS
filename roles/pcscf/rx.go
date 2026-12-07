package pcscf

import (
	"errors"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"vectorcore-ims/internal/multipart"
	"vectorcore-ims/internal/proxy"
	"vectorcore-ims/internal/rtpengine"
	"vectorcore-ims/internal/rx"
	"vectorcore-ims/internal/sdp"
	"vectorcore-ims/internal/sip"
)

// What to do with a call when no PCRF gives a decision. TS 29.214 §4.4.1 and
// §4.4.3: no answer, a late one, or one that is not a success is "outside the
// scope of this specification and based on operator policy".
const (
	rxContinue = "continue"
	rxReject   = "reject"
)

// OPEN: not done, because optional ("may"):
//   - TS 29.214 A.8 — signalling flow information for a registration.
//   - TS 29.214 A.1 — AA-Request for an offer alone.
//   - TS 29.214 A.2.1, A.2.2 — closing the gates before the 200.
//   - TS 29.214 §4.4.1 — AF-Charging-Identifier. With the ICID as its value, two
//     phones here that call each other would use the same one, and §5.5.1
//     DUPLICATED_AF_SESSION allows the PCRF to refuse that.
//
// OPEN: TS 29.214 A.7 — early session disposition and multipart bodies.

// callMedia is what one call has negotiated and told the PCRF or PCF.
type callMedia struct {
	session policySession   // Rx or N5; nil without either
	relay   *rtpengine.Call // nil without rtpengine
	codecs  *transcoding    // with relay
	appID   string

	mu                   sync.Mutex
	both                 map[uint32]bool
	offers               map[string][]sdp.Media // offers made in a response, by far tag
	answers              map[string][]rx.Media  // last result, by far tag
	several              bool                   // SEVERAL_DIALOGUES was sent
	phoneCodec, farCodec string                 // of the last answer, for the API
	transcoded           bool
	direct               bool // no media server took the call; it goes on without
}

// end is run however the call ends.
func (c *callMedia) end() {
	if c.session != nil {
		c.session.End() // TS 29.214 §4.4.4, TS 29.514 §4.2.4.2
	}
	if c.relay != nil {
		c.relay.End()
	}
}

// startMedia gives a new call its Rx or N5 session and its place at the media
// server.
func (p *PCSCF) startMedia(d *dialog) {
	if p.rx == nil && p.n5 == nil && p.relay == nil {
		return
	}
	d.media = &callMedia{both: map[uint32]bool{}, offers: map[string][]sdp.Media{}, answers: map[string][]rx.Media{}}
	if s := p.newPolicySession(d); s != nil {
		d.media.session = s
	}
	if p.relay != nil {
		// Not the Call-ID alone: a call between two phones here passes twice.
		d.media.codecs = newTranscoding()
		d.media.relay = p.relay.NewCall(d.callID + "/" + d.token)
	}
}

func isSDP(m *sip.Message) bool {
	ct, _, _ := strings.Cut(m.Get("Content-Type"), ";")
	return len(m.Body) > 0 && strings.EqualFold(strings.TrimSpace(ct), "application/sdp")
}

// sessionPart finds the session description in m: the whole body, or one part
// of a multipart body. put writes a changed description back into m. With no
// description, desc is nil; skip then says why a multipart body is left alone.
//
// RFC 5621 §4.1 — e.g. an INVITE with a session description and a location
// object (TS 24.229 §5.1.6.8: emergency INVITE with PIDF-LO). §4.2: an unknown
// multipart subtype is treated as multipart/mixed.
// RFC 3261 §20.11 — with no Content-Disposition, application/sdp is "session".
//
// OPEN: TS 24.229 §6.7.2.1 / RFC 5621 — these are passed on unchanged, so the
// media bypasses rtpengine and gets no Rx: multipart/alternative and
// multipart/related (which description is used?), a nested multipart body,
// more than one session description, a description with another disposition
// (TS 29.214 A.7: early-session), and a part with a transfer encoding other
// than 7bit, 8bit or binary (RFC 5621 §3.2: SIP uses binary).
func sessionPart(m *sip.Message) (desc []byte, put func([]byte), skip string) {
	if isSDP(m) {
		return m.Body, func(b []byte) { m.Body = b }, ""
	}
	ct := m.Get("Content-Type")
	if len(m.Body) == 0 || !multipart.IsMultipart(ct) {
		return nil, nil, ""
	}
	body, err := multipart.Parse(ct, m.Body)
	if err != nil {
		return nil, nil, err.Error()
	}
	if body.Subtype == "alternative" || body.Subtype == "related" {
		return nil, nil, "multipart/" + body.Subtype
	}
	at := -1
	for i, part := range body.Parts {
		t := part.ContentType()
		if strings.HasPrefix(t, "multipart/") {
			return nil, nil, "nested multipart body"
		}
		if t != "application/sdp" {
			continue
		}
		if d := part.Disposition(); d != "" && d != "session" {
			return nil, nil, "session description with disposition " + d
		}
		if e := strings.ToLower(part.Header["content-transfer-encoding"]); e != "" && e != "7bit" && e != "8bit" && e != "binary" {
			return nil, nil, "session description with transfer encoding " + e
		}
		if at >= 0 {
			return nil, nil, "more than one session description"
		}
		at = i
	}
	if at < 0 {
		return nil, nil, ""
	}
	return body.Parts[at].Content, func(b []byte) { m.Body = body.Replace(at, b) }, ""
}

// body returns the session description in m, or nil.
func (p *PCSCF) body(m *sip.Message) []sdp.Media {
	desc, _, _ := sessionPart(m)
	if desc == nil {
		return nil
	}
	list, err := sdp.Parse(desc)
	if err != nil {
		p.log.Warn("session description not readable", "call_id", m.Get("Call-ID"), "err", err)
		return nil
	}
	return list
}

// icsi is TS 29.214 A.1 NOTE 3 — the topmost +g.3gpp.icsi-ref of Feature-Caps.
func icsi(m *sip.Message) string {
	list, _ := m.List("Feature-Caps")
	for _, v := range list {
		for _, part := range strings.Split(v, ";") {
			name, val, _ := strings.Cut(strings.TrimSpace(part), "=")
			if strings.EqualFold(strings.TrimSpace(name), "+g.3gpp.icsi-ref") {
				return strings.Trim(strings.TrimSpace(val), `"`)
			}
		}
	}
	return ""
}

// negotiated tells the PCRF about an answer (TS 29.214 A.1) and waits for its
// decision (TS 29.213 §B.2.1, §B.2.2, §B.3.1).
//
// offer and answer are as the phone sees them, so that the filters match the
// packets on its bearer. TS 29.213 table 6.2.2 NOTE 8 — "downlink SDP" is what
// was sent to the UE.
func (p *PCSCF) negotiated(d *dialog, tag string, offer, answer []sdp.Media, offerFromUE, final bool) error {
	c := d.media
	c.mu.Lock()
	list, skipped := mediaFor(offer, answer, offerFromUE, c.both)
	c.answers[tag] = list
	c.mu.Unlock()
	if len(skipped) > 0 {
		p.log.Warn("media left out of Rx", "call_id", d.callID, "why", skipped)
	}
	return p.authorize(d, tag, final)
}

// authorize sends what was negotiated with one far side.
func (p *PCSCF) authorize(d *dialog, tag string, final bool) error {
	c := d.media
	c.mu.Lock()
	list := c.answers[tag]
	if final {
		// A.3.2 — only the side that answered is left.
		c.several = false
	} else if len(c.answers) > 1 {
		c.several = true // A.3.1
	}
	r := rx.Request{UE: d.reg.place.ueAddr(), AppID: c.appID, Media: list, Several: c.several, ServiceURN: service(d.emergency)}
	c.mu.Unlock()
	if len(list) == 0 || c.session == nil {
		return nil
	}
	p.store.mu.Lock()
	for _, id := range d.reg.identities {
		if strings.HasPrefix(id.URI, "sip:") {
			r.SIPURI = id.URI
			break
		}
	}
	p.store.mu.Unlock()
	return c.session.Authorize(r)
}

// refused reports whether the call may not go on.
func (p *PCSCF) refused(d *dialog, err error) bool {
	if no, known := p.refusedN5(d, err); known {
		return no
	}
	var no *rx.Refused
	switch {
	case errors.As(err, &no):
		// OPEN: TS 24.229 §5.2.7.2 speaks of a refusal without an acceptable
		// bandwidth. Acceptable-Service-Info is not read yet: what must be done
		// with it?
		return true
	case errors.Is(err, rx.ErrNoAnswer) && d.emergency != "":
		return p.cfg().Emergency.RxNoAnswer == rxReject
	case errors.Is(err, rx.ErrNoAnswer):
		return p.cfg().RxNoAnswer == rxReject
	}
	return false
}

// holdInitial follows responses to an INVITE that starts a call.
// TS 24.229 §5.2.7.2 — a refusal is a 500. §5.2.7.3 is silent for calls to the
// phone; §5.2.8.1.1 also uses 500 there.
func (p *PCSCF) holdInitial(d *dialog, offer []sdp.Media, farTag func(*sip.Message) string) func(*sip.Message) int {
	return func(r *sip.Message) int {
		tag, final := farTag(r), r.StatusCode >= 200
		if tag == "" {
			return 0
		}
		if d.originated {
			if v := icsi(r); v != "" {
				d.media.mu.Lock()
				d.media.appID = v
				d.media.mu.Unlock()
			}
		}
		answers := offer != nil
		offerer, other := tagOf(r, "From"), tagOf(r, "To")
		if !answers {
			offerer, other = other, offerer
		}
		body, err := p.relayed(d, r, answers, !d.originated, offerer, other)
		if err != nil {
			return 500 // RFC 3261 §21.5.1
		}
		switch {
		case body != nil && answers:
			err = p.negotiated(d, tag, offer, body, d.originated, final)
		case body != nil:
			d.media.mu.Lock()
			d.media.offers[tag] = body
			d.media.mu.Unlock()
		case final:
			d.media.mu.Lock()
			again := d.media.several
			d.media.mu.Unlock()
			if again {
				err = p.authorize(d, tag, true)
			}
		}
		if p.refused(d, err) {
			return 500
		}
		return 0
	}
}

// subsequentMedia follows offers and answers inside a call. fromUE tells who
// sent the request.
//
// OPEN: TS 24.229 §5.2.7.2 — does its 500 also apply to a re-INVITE or UPDATE
// in a call that is up? (Re-read 2026-12-05: it speaks only of an INVITE for a
// session "being established".) The change is let through for now; the PCRF still has
// what it accepted before (TS 29.214 §4.4.2).
func (p *PCSCF) subsequentMedia(m *sip.Message, d *dialog, tag string, fromUE bool, dec *proxy.Decision) {
	if d.media == nil || p.store.isReleasing(d) {
		return
	}
	c := d.media
	from, to := tagOf(m, "From"), tagOf(m, "To")
	if m.Method == "ACK" || m.Method == "PRACK" {
		c.mu.Lock()
		offer := c.offers[tag]
		c.mu.Unlock()
		if offer != nil || m.Method == "ACK" { // also an ACK sent again
			body, err := p.relayed(d, m, true, fromUE, to, from)
			if body == nil && err == nil || offer == nil {
				return
			}
			if err != nil {
				p.release(d)
				return
			}
			c.mu.Lock()
			delete(c.offers, tag)
			c.mu.Unlock()
			// RFC 3264 in RFC 3261 §13.2.1 and RFC 3262 §5: the answer.
			if p.refused(d, p.negotiated(d, tag, offer, body, !fromUE, p.store.isAnswered(d))) {
				p.release(d)
			}
			return
		}
	}
	if m.Method != "INVITE" && m.Method != "UPDATE" && m.Method != "PRACK" {
		return
	}
	body, err := p.relayed(d, m, false, fromUE, from, to)
	if err != nil {
		relayFailed(dec, err) // RFC 3261 §14.1 — the session stays as it was
		return
	}
	if body == nil && m.Method != "INVITE" {
		return
	}
	dec.Hold = func(r *sip.Message) int {
		offerer, other := from, to
		if body == nil {
			offerer, other = to, from
		}
		b, err := p.relayed(d, r, body != nil, !fromUE, offerer, other)
		if err != nil {
			p.release(d)
			return 0
		}
		switch {
		case b != nil && body != nil:
			up := p.store.isAnswered(d)
			if err := p.negotiated(d, tag, body, b, fromUE, up); p.refused(d, err) {
				if up {
					p.log.Warn("media change refused by the PCRF, passed on", "call_id", d.callID)
				} else {
					p.release(d)
				}
			}
		case b != nil:
			c.mu.Lock()
			c.offers[tag] = b
			c.mu.Unlock()
		}
		return 0
	}
}

// mediaLost handles an abort by the PCRF (TS 29.214 §4.4.6.1, §4.4.6.2) or a
// termination request by the PCF (TS 29.514 §4.2.5.3; TS 24.229 §5.2.8.1.2
// applies to both).
func (p *PCSCF) mediaLost(d *dialog, cause string, wait time.Duration) {
	d.media.session.End()
	p.store.mu.Lock()
	defer p.store.mu.Unlock()
	if d.removed || d.lost != nil {
		return
	}
	p.log.Warn("media resources lost", "call_id", d.callID, "cause", cause)
	// TS 24.229 §5.2.8.1.1, §5.2.8.1.2 — an operator defined time.
	d.lost = time.AfterFunc(wait, func() { p.release(d) })
}

// release ends a call from here (TS 24.229 §5.2.8.1).
func (p *PCSCF) release(d *dialog) {
	p.store.mu.Lock()
	if d.removed || d.releasing {
		p.store.mu.Unlock()
		return
	}
	abort := d.abort
	if !d.answers {
		p.store.mu.Unlock()
		if abort != nil {
			p.log.Warn("call being set up is cancelled", "call_id", d.callID)
			abort(500, "SIP;cause=503") // §5.2.8.1.1 1) b)
		}
		return
	}
	// §5.2.8.1.2 1), 3) — BYE to the far side.
	d.releasing = true
	var byes []*sip.Message
	for _, l := range d.legs {
		if !l.confirmed {
			continue
		}
		d.cseq++
		m := newBye(l.contact, l.local, l.remote, d.callID, d.cseq, l.routes)
		// 1) b) — RFC 3326.
		m.Add("Reason", "SIP;cause=503")
		byes = append(byes, m)
	}
	icid := d.icid
	p.store.mu.Unlock()
	if d.media != nil && d.media.session != nil { // no media without Rx (limitGuest)
		d.media.session.End()
	}
	p.log.Warn("call released", "call_id", d.callID)
	var left atomic.Int64
	left.Store(int64(len(byes)))
	if len(byes) == 0 {
		p.store.endDialog(d, "released by us")
	}
	for _, m := range byes {
		if icid != "" {
			p.charge(m, icid)
		}
		dec := p.toCore(m, proxy.Decision{})
		p.try(m, dec.Hops, func(*sip.Message) {
			if left.Add(-1) == 0 {
				p.store.endDialog(d, "released by us")
			}
		})
	}
}

func newBye(target, from, to, callID string, cseq uint32, routes []string) *sip.Message {
	m := &sip.Message{Method: "BYE", RequestURI: target}
	m.Add("Max-Forwards", "70") // RFC 3261 §8.1.1.6
	m.Add("From", from)
	m.Add("To", to)
	m.Add("Call-ID", callID)
	m.Add("CSeq", strconv.FormatUint(uint64(cseq), 10)+" BYE")
	if len(routes) > 0 {
		m.SetList("Route", bracket(routes)) // loose routers only
	}
	m.Add("Content-Length", "0")
	return m
}

// abandoned ends a dialog whose 2xx is not passed on: the caller has got 500.
// RFC 3261 §13.2.2.4 — every 2xx is acknowledged, then BYE.
func (p *PCSCF) abandoned(routes func(*sip.Message) []string, hops func(*sip.Message) []proxy.Hop) func(*sip.Message) {
	var mu sync.Mutex
	seen := map[string]bool{}
	return func(r *sip.Message) {
		n, _, err := r.CSeq()
		c, err2 := sip.ParseNameAddr(r.Get("Contact"))
		if err != nil || err2 != nil {
			return
		}
		bye := newBye(c.URI, r.Get("From"), r.Get("To"), r.Get("Call-ID"), n+1, routes(r))
		list := hops(bye)
		if len(list) == 0 {
			return
		}
		ack := bye.Clone()
		ack.Method = "ACK"
		ack.Set("CSeq", strconv.FormatUint(uint64(n), 10)+" ACK")
		via := p.layer.Via(list[0].Dest, sip.NewBranch())
		ack.Prepend("Via", via.String())
		p.wire.Send(list[0].Dest, ack.Bytes(), func(err error) { p.log.Warn("ACK not sent", "err", err) })
		tag := tagOf(r, "To")
		mu.Lock()
		again := seen[tag]
		seen[tag] = true
		mu.Unlock()
		if !again {
			bye.Add("Reason", "SIP;cause=503") // TS 24.229 §5.2.8.1.2 1) b)
			p.try(bye, list, func(*sip.Message) {})
		}
	}
}

// Close ends every registration and call, so that the PCRF is told.
// The same cleanup as for any other end.
func (p *PCSCF) Close() {
	p.store.mu.Lock()
	defer p.store.mu.Unlock()
	for _, r := range p.store.byToken {
		p.store.remove(r, "stopping")
	}
}
