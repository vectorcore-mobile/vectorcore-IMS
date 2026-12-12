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
// OPEN: encrypted media (an SAVP profile) is left out of the server, as at the
// P-CSCF (operator decision 2026-12-05 there); here that shows each side the
// other's media address. Not decided for the IBCF.

var errMultipart = errors.New("session description in a multipart body that cannot be changed")

// media is the media of one call, used only from the call's goroutine.
type media struct {
	call    *rtpengine.Call
	codecs  *imsalg.Transcoding
	direct  bool
	offerBy string // "a" or "b": whose offer waits for an answer
}

func newMedia(rc *rtpengine.Client) *media {
	if rc == nil {
		return nil
	}
	return &media{call: rc.NewCall(sip.NewTag()), codecs: imsalg.NewTranscoding()}
}

func encrypted(list []sdp.Media) bool {
	for _, m := range list {
		if m.Port != 0 && strings.Contains(strings.ToUpper(m.Proto), "SAVP") {
			return true
		}
	}
	return false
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
	if !answer && encrypted(list) {
		if md.call.Started() {
			return errors.New("encrypted media offered in a call that uses rtpengine")
		}
		md.direct = true
	}
	if md.direct {
		return nil
	}
	from, to := sender, receiver
	if answer {
		from, to = receiver, sender // the offerer's tag first
	}
	result, err := md.call.Do(rtpengine.Media{Answer: answer, From: from, To: to,
		Trans: kind(in) + " " + in.Get("CSeq") + " " + sender, SDP: desc}, func(t *rtpengine.Turn) ([]byte, error) {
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
