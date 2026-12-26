package pcscf

import (
	"errors"
	"strings"

	"vectorcore-ims/internal/proxy"
	"vectorcore-ims/internal/rtpengine"
	"vectorcore-ims/internal/sdp"
	"vectorcore-ims/internal/sip"
	"vectorcore-ims/roles/imsalg"
)

// The P-CSCF as IMS-ALG, with rtpengine as IMS-AGW (TS 24.229 §6.7.2.1): media
// goes through the server, so its addresses replace those in each description.
//
// What happens without a server is local policy (decision 2026-12-04).
//
// A description inside a multipart body is handled like any other (§6.7.2.1
// makes no exception; an emergency INVITE with the phone's location is SDP plus
// PIDF-LO, §5.1.6.8). Only the SDP part changes; see imsalg.SessionPart for the cases
// still left alone. Operator decision 2026-12-05.
// OPEN: RFC 3264 §8 — a refused change leaves the session as it was. The ng
// protocol has no way back, so the server keeps the refused offer. What to send?
// Encrypted media (an "SAVP" profile: SDES or DTLS-SRTP) does not use the
// server. TS 24.229 §6.7.2.2 applies only if the P-CSCF announced media
// security ("mediasec", §7.2A.7) at registration, which we never do, so such an
// offer is end-to-end security. Tested 2026-12-05 (12.5.1 and 13.5.1, our
// flags): rtpengine adds its own SDES suites and DTLS, re-keys when the far
// side takes one of them, and drops a DTLS handshake. Its "passthrough" flag
// relays untouched in 12.5.1 but leaves the media out in 13.5.1, and is not in
// its protocol document. Operator decision 2026-12-05: leave such calls out of
// the server, and log it.
//
// OPEN: encrypted media offered in a call that already uses the server cannot
// leave it cleanly; the change is refused with 488 (RFC 3261 §21.4.26), so the
// session stays as it was (RFC 3264 §8). No spec text covers this.

var (
	errSDP       = errors.New("session description is not readable")
	errEncrypted = errors.New("encrypted media offered in a call that uses rtpengine")
)

// encrypted reports whether a description has encrypted media in use.
func encrypted(list []sdp.Media) bool {
	for _, m := range list {
		if m.Port != 0 && strings.Contains(strings.ToUpper(m.Proto), "SAVP") {
			return true
		}
	}
	return false
}

// noMedia reports whether every media line has port 0.
func noMedia(list []sdp.Media) bool {
	for _, m := range list {
		if m.Port != 0 {
			return false
		}
	}
	return len(list) > 0
}

// UseRTPEngine turns the media server on. It must be called before the first message.
func (p *PCSCF) UseRTPEngine(c *rtpengine.Client) error {
	if p.cfg().RelayNoAnswer != rxContinue && p.cfg().RelayNoAnswer != rxReject {
		return errors.New("rtpengine.no_answer must be continue or reject")
	}
	p.relay = c
	return nil
}

// relayed puts the server into the description in m, if there is one.
// It returns what the phone sees: what it sent, or what it gets.
// offerer and other are the tags of the two sides.
func (p *PCSCF) relayed(d *dialog, m *sip.Message, answer, fromUE bool, offerer, other string) ([]sdp.Media, error) {
	before := p.body(m)
	c := d.media
	if c == nil {
		return before, nil
	}
	plain := func() {
		if v := imsalg.FirstSpeech(before); answer && v != "" {
			c.agreed(v, v, false)
		}
	}
	if c.relay == nil {
		plain()
		return before, nil
	}
	desc, put, skip := imsalg.SessionPart(m)
	if before == nil {
		if desc != nil {
			return nil, errSDP
		}
		if skip != "" {
			p.log.Warn("multipart body: media does not use rtpengine", "call_id", d.callID, "why", skip)
		}
		return nil, nil
	}
	c.mu.Lock()
	direct := c.direct
	c.mu.Unlock()
	if direct {
		plain()
		return before, nil
	}
	// TS 24.390 §4.5.2 — a USSD session has only media with port 0, in the offer
	// and in the answer: "media resources are not requested". rtpengine refuses
	// such an offer ("Error rewriting SDP", seen in the lab 2026-12-26). Media
	// added later goes through the server as usual.
	if noMedia(before) && !c.relay.Started() {
		return before, nil
	}
	if !answer && encrypted(before) {
		if c.relay.Started() {
			p.log.Warn("encrypted media offered in a call that uses rtpengine: change refused", "call_id", d.callID)
			return nil, errEncrypted
		}
		c.mu.Lock()
		c.direct = true
		c.mu.Unlock()
		p.log.Info("encrypted media: call does not use rtpengine, so encryption stays end-to-end", "call_id", d.callID)
		return before, nil
	}
	// Repeats are known by the sender's CSeq.
	out, err := c.relay.Do(rtpengine.Media{Answer: answer, From: offerer, To: other,
		Trans: m.Get("CSeq") + " " + tagOf(m, "From"), SDP: desc}, func(t *rtpengine.Turn) ([]byte, error) {
		// Only the transport is taken, and codecs for transcoding. rtpengine also
		// edits the others: 13.2.1.1 removes EVS from an answer with hf-only=1.
		// TS 24.229 §6.7.2.1 — the address and port come from the IMS-AGW.
		if !answer {
			return c.codecs.Offer(t, desc, before, offerer, other, p.cfg().Transcode)
		}
		out, used, err := c.codecs.Answer(t, desc, before, offerer, other)
		if err != nil {
			return nil, err
		}
		if used[0] == "" {
			if list, err := sdp.Parse(out); err == nil {
				if v := imsalg.FirstSpeech(list); v != "" {
					c.agreed(v, v, false)
				}
			}
		} else {
			if fromUE { // the phone answered
				c.agreed(used[1], used[0], true)
			} else {
				c.agreed(used[0], used[1], true)
			}
			p.log.Info("call is transcoded", "call_id", d.callID, "offerer", used[0], "answerer", used[1])
		}
		return out, nil
	})
	if err != nil {
		p.log.Error("rtpengine did not handle the media", "call_id", d.callID, "answer", answer, "err", err)
		if c.relay.Started() || p.cfg().RelayNoAnswer == rxReject || errors.Is(err, rtpengine.ErrEnded) {
			return nil, err
		}
		c.mu.Lock()
		c.direct = true
		c.mu.Unlock()
		return before, nil
	}
	put(out)
	after := p.body(m)
	if after == nil {
		p.log.Error("rtpengine sent an unreadable description", "call_id", d.callID)
		return nil, errSDP
	}
	if fromUE {
		return before, nil
	}
	return after, nil
}

// relayFailed is the answer to a request whose media cannot be handled.
// RFC 3261 §21.5.1, §21.4.1.
func relayFailed(dec *proxy.Decision, err error) {
	dec.Reject, dec.Why = 500, "media not handled by rtpengine"
	switch {
	case errors.Is(err, errSDP):
		dec.Reject, dec.Why = 400, err.Error()
	case errors.Is(err, errEncrypted):
		dec.Reject, dec.Why = 488, err.Error()
	}
}
