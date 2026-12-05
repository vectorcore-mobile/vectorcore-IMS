package pcscf

import (
	"errors"
	"strings"

	"vectorcore-ims/internal/proxy"
	"vectorcore-ims/internal/rtpengine"
	"vectorcore-ims/internal/sdp"
	"vectorcore-ims/internal/sip"
)

// The P-CSCF as IMS-ALG, with rtpengine as IMS-AGW (TS 24.229 §6.7.2.1): media
// goes through the server, so its addresses replace those in each description.
//
// What happens without a server is local policy (decision 2026-12-04).
//
// OPEN: TS 24.229 §6.7.2.1 — what must be done with a description inside a
// multipart body? It is passed on unchanged, so that media bypasses the server.
// (2026-12-05: §6.7.2.1 makes no exception for it, and an emergency INVITE with
// the phone's location is multipart: SDP plus PIDF-LO, §5.1.6.8. Such a call
// gets no relay and no Rx today. To be decided: handle the SDP part.)
// OPEN: RFC 3264 §8 — a refused change leaves the session as it was. The ng
// protocol has no way back, so the server keeps the refused offer. What to send?
// OPEN: TS 24.229 §6.7.2.2 — media security between phone and network. It
// applies only if the P-CSCF announced it ("mediasec", §7.2A.7) at
// registration, which we never do; an SRTP offer is then end-to-end security.
// Tested 2026-12-05 against rtpengine 12.5 with our offer flags: it adds its
// own SDES suites and a DTLS fingerprint, and it always decrypts and encrypts
// again (docs/architecture.md: SRTP pass-through "isn't implemented"), so it
// cannot keep an end-to-end SRTP call end-to-end. To be decided.

var errSDP = errors.New("session description is not readable")

// UseRTPEngine turns the media server on. It must be called before the first message.
func (p *PCSCF) UseRTPEngine(c *rtpengine.Client) error {
	if p.set.RelayNoAnswer != rxContinue && p.set.RelayNoAnswer != rxReject {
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
		if v := firstSpeech(before); answer && v != "" {
			c.agreed(v, v, false)
		}
	}
	if c.relay == nil {
		plain()
		return before, nil
	}
	if before == nil {
		if isSDP(m) {
			return nil, errSDP
		}
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(m.Get("Content-Type"))), "multipart/") {
			p.log.Warn("multipart body: media does not use rtpengine", "call_id", d.callID)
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
	// Repeats are known by the sender's CSeq.
	out, err := c.relay.Do(rtpengine.Media{Answer: answer, From: offerer, To: other,
		Trans: m.Get("CSeq") + " " + tagOf(m, "From"), SDP: m.Body}, func(t *rtpengine.Turn) ([]byte, error) {
		// Only the transport is taken, and codecs for transcoding. rtpengine also
		// edits the others: 13.2.1.1 removes EVS from an answer with hf-only=1.
		// TS 24.229 §6.7.2.1 — the address and port come from the IMS-AGW.
		if !answer {
			return c.codecs.offer(t, m.Body, before, offerer, other, p.set.Transcode)
		}
		out, used, err := c.codecs.answer(t, m.Body, before, offerer, other)
		if err != nil {
			return nil, err
		}
		if used[0] == "" {
			if list, err := sdp.Parse(out); err == nil {
				if v := firstSpeech(list); v != "" {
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
		if c.relay.Started() || p.set.RelayNoAnswer == rxReject || errors.Is(err, rtpengine.ErrEnded) {
			return nil, err
		}
		c.mu.Lock()
		c.direct = true
		c.mu.Unlock()
		return before, nil
	}
	m.Body = out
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
	if errors.Is(err, errSDP) {
		dec.Reject, dec.Why = 400, err.Error()
	}
}
