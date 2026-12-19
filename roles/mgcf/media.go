package mgcf

import (
	"errors"
	"strings"

	"vectorcore-ims/internal/b2bua"
	"vectorcore-ims/internal/rtpengine"
	"vectorcore-ims/internal/sdp"
	"vectorcore-ims/internal/sip"
	"vectorcore-ims/roles/imsalg"
)

// rtpengine stands in for the IM-MGW: both sides are RTP, so the gateway's
// work is to relay and transcode (TS 29.235 §7.2.6, §7.3.7: "shall not use the
// MGW bypass option"; without rtpengine that is the operator's choice).

// trunkTag names the trunk's side to rtpengine: SIP-I has no forking (TS
// 29.231 §5.7), and the side must keep its ports when the MGCF has answered
// for it before it was called (wait.go).
const trunkTag = "trunk"

var errDTLS = errors.New("DTLS-SRTP offered")

type media struct {
	call    *rtpengine.Call
	codecs  *imsalg.Transcoding
	offerBy string // "ims" or "trunk": whose offer waits for an answer
	known   bool   // rtpengine has the trunk's side
}

func newMedia(rc *rtpengine.Client) *media {
	if rc == nil {
		return nil
	}
	return &media{call: rc.NewCall(sip.NewTag()), codecs: imsalg.NewTranscoding()}
}

// SRTP, if a phone ever offers it end to end, is passed on unchanged, as by
// the IBCF (TS 24.229 §4.2B.2).
var plain = rtpengine.Crypto{SDESOnly: true, NoNewSuites: true}

// relay gives the description as the other side gets it. toTrunk: it goes to
// the trunk. ims is the tag of the IMS side. all are codecs to add to an
// offer. Without rtpengine it is returned as it is.
func (md *media) relay(in *sip.Message, desc []byte, toTrunk bool, ims string, all []string) ([]byte, error) {
	if md == nil {
		return desc, nil
	}
	me, other := "ims", "trunk"
	sender, receiver := ims, trunkTag
	if !toTrunk {
		me, other, sender, receiver = other, me, receiver, sender
	}
	list, err := sdp.Parse(desc)
	if err != nil {
		return nil, err
	}
	// RFC 3261 §13.2.1, RFC 3262 §5, RFC 3311 §5: an answer when the other
	// side's offer waits for one, else an offer.
	answer := md.offerBy == other
	for _, m := range list {
		if !answer && m.Port != 0 && strings.Contains(strings.ToUpper(m.Proto), "TLS") {
			return nil, errDTLS
		}
	}
	from, to := sender, receiver
	if answer {
		from, to = receiver, sender
	} else if toTrunk && !md.known {
		to = ""
	}
	out, err := md.call.Do(rtpengine.Media{Answer: answer, From: from, To: to, Trans: trans(in) + " " + sender, SDP: desc, Crypto: plain},
		func(t *rtpengine.Turn) ([]byte, error) {
			if answer {
				b, _, err := md.codecs.Answer(t, desc, list, from, to)
				return b, err
			}
			return md.codecs.Offer(t, desc, list, from, to, all)
		})
	if err != nil {
		return nil, err
	}
	md.known = md.known || answer || !toTrunk
	switch {
	case !answer:
		md.offerBy = me
	case in.IsRequest() || in.StatusCode >= 200 || hasOption(in, "Require", "100rel"):
		md.offerBy = "" // final: not a preview in an unreliable 1xx
	}
	return out, nil
}

func trans(m *sip.Message) string {
	if m.IsRequest() {
		return "request " + m.Get("CSeq")
	}
	return "response " + m.Get("CSeq")
}

// stand answers the caller's offer with ours (wait.go), so that rtpengine
// opens its ports toward the caller; again for each newer offer of it.
func (md *media) stand(in *sip.Message, offer, answer []byte, ims string, again bool) ([]byte, error) {
	m := rtpengine.Media{From: ims, Trans: trans(in) + " wait", SDP: offer, Crypto: plain}
	if again {
		m.To = trunkTag
	}
	if _, err := md.call.Change(m); err != nil {
		return nil, err
	}
	out, err := md.call.Change(rtpengine.Media{Answer: true, From: ims, To: trunkTag, Trans: m.Trans, SDP: answer, Crypto: plain})
	if err != nil {
		return nil, err
	}
	md.known = true
	return sdp.Merge(answer, out, nil)
}

func (md *media) end() {
	if md != nil {
		md.call.End()
	}
}

// rejected: an offer was refused (RFC 3264 §4).
func (md *media) rejected(byTrunk bool) {
	if md == nil {
		return
	}
	if byTrunk && md.offerBy == "ims" || !byTrunk && md.offerBy == "trunk" {
		md.offerBy = ""
	}
}

func tagOf(v string) string {
	n, err := sip.ParseNameAddr(v)
	if err != nil {
		return ""
	}
	return n.Tag()
}

// imsTag is the tag of the IMS side of a message: its sender or receiver.
func imsTag(in *sip.Message, toward *b2bua.Leg, toTrunk bool) string {
	if !toTrunk {
		return toward.RemoteTag
	}
	if in.IsRequest() {
		return tagOf(in.Get("From"))
	}
	return tagOf(in.Get("To"))
}
