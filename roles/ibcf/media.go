package ibcf

import (
	"errors"
	"strings"

	"vectorcore-ims/internal/b2bua"
	"vectorcore-ims/internal/rtpengine"
	"vectorcore-ims/internal/sdp"
	"vectorcore-ims/internal/sip"
	"vectorcore-ims/roles/imsalg"
)

// The IBCF as IMS-ALG with rtpengine as TrGW (TS 24.229 §6.7.1, TS 23.228
// §4.14): media goes through the server, so its addresses replace those in
// each description and neither side learns the other's media addresses.
// Transcoding is §6.7.1.3 with annex T.2 (roles/imsalg).
//
// OPEN: rtpengine with separate inside and outside interfaces needs the ng
// "direction" option; it is not sent, so one interface serves both sides
// (enough where both are on one network, as in the lab).
//
// Encrypted media (SRTP), per peer (operator decision 2026-12-12), SDES keys
// only (RFC 4568); every call's media goes through the server, so neither
// side sees the other's media address:
//   - pass: what each side offers goes on. End-to-end SRTP (TS 24.229
//     §4.2B.2: network entities "not applicable") crosses unchanged: no
//     suites are added, so with the same suite on both sides the server
//     passes the packets as they are.
//   - terminate: always SRTP toward the peer, plain RTP inside; a peer's
//     offer without SRTP is refused (488).
//   - osrtp: an offer toward the peer becomes opportunistic (RFC 8643: plain
//     RTP profile with a=crypto), so the peer uses SRTP if it can; a peer's
//     SRTP or OSRTP offer is ended at the server, plain RTP inside.
// terminate and osrtp are local policy, not a 3GPP procedure: TS 24.229
// §4.2B.2 has media security only end to end or between the UE and the
// P-CSCF, and NDS/IP "does not extend to the user plane" (TS 33.210 §4.4).
// Our phones offer no SRTP (none in testdata/pcaps), so for them terminate
// and osrtp are the only way to SRTP toward a carrier.
// With terminate and osrtp the NULL suites (RFC 4568 §6.2.3: no encryption)
// are never offered or taken, and a terminate peer's offer with no other
// suite gets 488.
// OPEN: DTLS-SRTP (UDP/TLS/RTP/SAVP) is not handled: such an offer gets 488.

var (
	errMultipart = errors.New("session description in a multipart body that cannot be changed")
	errDTLS      = errors.New("DTLS-SRTP offered; only SDES is supported")
	errPlain     = errors.New("plain RTP offered by a peer that must use SRTP")
)

// notAcceptable reports whether an error means the offer gets 488 (RFC 3261
// §21.4.26).
func notAcceptable(err error) bool {
	return errors.Is(err, errMultipart) || errors.Is(err, errDTLS) || errors.Is(err, errPlain)
}

// media is the media of one call, used only from the call's goroutine.
type media struct {
	call     *rtpengine.Call
	codecs   *imsalg.Transcoding
	srtp     SRTPMode
	outsideA bool   // the A leg is toward the peer (a call in)
	offerBy  string // "a" or "b": whose offer waits for an answer
}

func newMedia(rc *rtpengine.Client, srtp SRTPMode, outsideA bool) *media {
	if rc == nil {
		return nil
	}
	return &media{call: rc.NewCall(sip.NewTag()), codecs: imsalg.NewTranscoding(), srtp: srtp, outsideA: outsideA}
}

func encrypted(list []sdp.Media) bool {
	for _, m := range list {
		if m.Port != 0 && strings.Contains(strings.ToUpper(m.Proto), "SAVP") {
			return true
		}
	}
	return false
}

// nullSuites are the SDES suites without encryption (RFC 4568 §6.2.3).
var nullSuites = []string{"NULL_HMAC_SHA1_80", "NULL_HMAC_SHA1_32"}

// ciphered reports whether an offer has an SDES key with a suite that
// encrypts.
func ciphered(list []sdp.Media) bool {
	for _, m := range list {
		for _, l := range m.Lines {
			v, ok := strings.CutPrefix(l, "a=crypto:")
			if f := strings.Fields(v); ok && len(f) > 1 && !strings.HasPrefix(strings.ToUpper(f[1]), "NULL_") {
				return true
			}
		}
	}
	return false
}

func dtls(list []sdp.Media) bool {
	for _, m := range list {
		if m.Port != 0 && strings.Contains(strings.ToUpper(m.Proto), "TLS") {
			return true
		}
	}
	return false
}

// profile is the RTP profile for the list, with feedback (AVPF) if any
// stream has it: "RTP/AVP", "RTP/AVPF", "RTP/SAVP" or "RTP/SAVPF".
func profile(list []sdp.Media, secure bool) string {
	p := "RTP/AVP"
	if secure {
		p = "RTP/SAVP"
	}
	for _, m := range list {
		if m.Port != 0 && strings.HasSuffix(strings.ToUpper(m.Proto), "AVPF") {
			return p + "F"
		}
	}
	return p
}

// crypto are the server's SRTP options for a description going toward the
// peer (toPeer) or inside.
func (md *media) crypto(list []sdp.Media, answer, toPeer bool) (rtpengine.Crypto, error) {
	c := rtpengine.Crypto{SDESOnly: true}
	if md.srtp != SRTPPass {
		c.NoSuites = nullSuites
	}
	if answer {
		// RFC 8643 §3 — a plain answer from inside to the peer's OSRTP
		// offer: the server keeps SRTP toward the peer.
		if toPeer && md.srtp == SRTPOpportune {
			c.OSRTP = []string{"accept"}
		}
		return c, nil
	}
	if dtls(list) {
		return c, errDTLS
	}
	enc := encrypted(list)
	switch {
	case md.srtp == SRTPPass:
		c.NoNewSuites = true
	case toPeer && md.srtp == SRTPTerminate:
		c.Protocol = profile(list, true)
	case toPeer && enc: // osrtp, end-to-end SRTP from inside
		c.NoNewSuites = true
	case toPeer: // osrtp
		c.OSRTP = []string{"offer"}
	case md.srtp == SRTPTerminate && (!enc || !ciphered(list)):
		return c, errPlain
	case enc:
		c.Protocol = profile(list, false)
	default: // osrtp: a plain or OSRTP offer from the peer goes inside plain
		c.NoSDES = true
	}
	return c, nil
}

// relay puts the server into the description of out, built from in, that
// goes toward leg l. all are the codecs that may be added to an offer toward
// that side.
func (md *media) relay(in, out *sip.Message, l *b2bua.Leg, all []string) error {
	side, other := "a", "b"
	if l.IsA() {
		side, other = "b", "a"
	}
	sender := tagOf(in.Get("From"))
	if !in.IsRequest() {
		sender = tagOf(in.Get("To"))
	}
	receiver := l.RemoteTag
	desc, put, skip := imsalg.SessionPart(out)
	code := out.StatusCode
	if desc == nil {
		if skip != "" {
			return errMultipart
		}
		// RFC 3264 §4 — a rejected request ends its offer.
		if !in.IsRequest() && code >= 300 && md.offerBy == other {
			md.offerBy = ""
		}
		return nil
	}
	list, err := sdp.Parse(desc)
	if err != nil {
		return err
	}
	// RFC 3261 §13.2.1, RFC 3262 §5, RFC 3311 §5: a description is the
	// answer when the other side's offer waits for one, else an offer.
	answer := md.offerBy == other
	crypto, err := md.crypto(list, answer, l.IsA() == md.outsideA)
	if err != nil {
		return err
	}
	from, to := sender, receiver
	if answer {
		from, to = receiver, sender // the offerer's tag first
	}
	result, err := md.call.Do(rtpengine.Media{Answer: answer, From: from, To: to,
		Trans: kind(in) + " " + in.Get("CSeq") + " " + sender, SDP: desc, Crypto: crypto}, func(t *rtpengine.Turn) ([]byte, error) {
		if answer {
			b, _, err := md.codecs.Answer(t, desc, list, from, to)
			return b, err
		}
		return md.codecs.Offer(t, desc, list, from, to, all)
	})
	if err != nil {
		return err
	}
	put(result)
	switch {
	case !answer:
		md.offerBy = side
	case in.IsRequest() || code >= 200 || reliable(in):
		// The answer is final: in an ACK or PRACK, a 2xx, or a reliable
		// 1xx (RFC 3262 §5). One in an unreliable 1xx is a preview that
		// the 2xx repeats (RFC 3261 §13.2.1).
		md.offerBy = ""
	}
	return nil
}

// kind and CSeq name a transaction for rtpengine.Call.Do, which takes the
// same description again in one as a repeat: a request and a response with
// the same CSeq (the peer's re-INVITE and its 200 to our INVITE) are not one.
func kind(m *sip.Message) string {
	if m.IsRequest() {
		return "request"
	}
	return "response"
}

func reliable(m *sip.Message) bool {
	for _, t := range strings.Split(m.Get("Require"), ",") {
		if strings.EqualFold(strings.TrimSpace(t), "100rel") {
			return true
		}
	}
	return false
}

func (md *media) end() {
	if md != nil {
		md.call.End()
	}
}

func tagOf(v string) string {
	n, err := sip.ParseNameAddr(v)
	if err != nil {
		return ""
	}
	return n.Tag()
}
