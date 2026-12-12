// Package imsalg is IMS-ALG behaviour shared by the roles that act as one:
// the P-CSCF (TS 24.229 §6.7.2) and the IBCF (§6.7.1).
package imsalg

import (
	"errors"
	"strings"

	"vectorcore-ims/internal/rtpengine"
	"vectorcore-ims/internal/sdp"
)

// Transcoding: TS 24.229 §6.7.2.8 (P-CSCF) and §6.7.1.3 (IBCF), both with the
// policy of annex T.2. Codecs are added
// to the first offer (decision 2026-12-04), at its end (T.2 NOTE 1), and used
// only if the answer has none of those that were offered.
//
// OPEN: RFC 4566 §5.8 — "b=AS" fits the codecs of the side that sent it. What
// must it be after codecs were added or replaced? (Re-read 2026-12-05: neither
// TS 24.229 §6.7.2.8 nor annex T.2 says; TS 26.114 is not pinned or read.) It is passed on unchanged, and
// so is what Rx gets from it (TS 29.213 table 6.2.1).

var ErrNoCodec = errors.New("no codec left after transcoding")

// Transcoding is what one call has agreed. It is used only inside Call.Do, one
// description at a time.
type Transcoding struct {
	offers map[string]*madeOffer // by the tag of the side that made it
	legs   map[[2]string]string  // codec toward the first tag, in the dialog with the second
	agreed map[[2]string]bool    // an answer was seen
}

type madeOffer struct {
	body  []byte
	media []sdp.Media
	added bool
	to    string // the other side's tag when it was made, "" if not yet known
}

func NewTranscoding() *Transcoding {
	return &Transcoding{offers: map[string]*madeOffer{}, legs: map[[2]string]string{}, agreed: map[[2]string]bool{}}
}

// wanted returns the codecs to add to an offer.
func (x *Transcoding) wanted(media []sdp.Media, offerer, other string, all []string) (tr rtpengine.Transcode) {
	have := map[string]bool{}
	for _, m := range media {
		if strings.Contains(strings.ToUpper(m.Proto), "SAVP") {
			return rtpengine.Transcode{} // T.2 F)
		}
		if m.Type != "audio" || m.Port == 0 {
			continue
		}
		for _, f := range m.Formats() {
			if f.Speech() {
				have[strings.ToLower(f.Name)] = true
				tr.Offered = append(tr.Offered, f.Name)
			}
		}
	}
	if x.agreed[[2]string{other, offerer}] {
		// T.2 G), H) — the codec in use on the other side; I) — else none.
		all = nil
		if leg := x.legs[[2]string{other, offerer}]; leg != "" {
			all = []string{leg}
		}
	}
	for _, n := range all {
		if !have[strings.ToLower(n)] {
			tr.Add = append(tr.Add, n)
		}
	}
	return tr
}

// Offer handles an offer.
func (x *Transcoding) Offer(t *rtpengine.Turn, body []byte, media []sdp.Media, offerer, other string, all []string) ([]byte, error) {
	reply, err := t.Offer(body, x.wanted(media, offerer, other, all))
	if err != nil {
		return nil, err
	}
	out, err := sdp.Merge(body, reply, func(i int) sdp.Codecs {
		if media[i].Type == "audio" && media[i].Port != 0 {
			return sdp.Append
		}
		return sdp.Keep
	})
	if err != nil {
		return nil, err
	}
	sent, err := sdp.Parse(out)
	if err != nil {
		return nil, err
	}
	made := &madeOffer{body: body, media: media, to: other}
	for i := range sent {
		made.added = made.added || len(sent[i].Formats()) > len(media[i].Formats())
	}
	x.offers[offerer] = made
	return out, nil
}

// needed reports whether no speech codec of the answer was in the offer.
func needed(offer, answer sdp.Media) bool {
	speech := false
	for _, a := range answer.Formats() {
		if !a.Speech() {
			continue
		}
		speech = true
		for _, o := range offer.Formats() {
			if a.Same(o) {
				return false
			}
		}
	}
	return speech
}

// Answer handles an answer. It returns the codecs on both sides of a transcoder.
func (x *Transcoding) Answer(t *rtpengine.Turn, body []byte, media []sdp.Media, offerer, other string) (out []byte, used [2]string, err error) {
	made := x.offers[offerer]
	if made == nil || !made.added || len(made.media) != len(media) {
		out, err = t.Answer(body)
		if err == nil {
			out, err = sdp.Merge(body, out, nil)
		}
		x.note(offerer, other, used, err)
		return out, used, err
	}
	how := make([]sdp.Codecs, len(media))
	any := false
	for i, m := range media {
		if m.Type == "audio" && m.Port != 0 && needed(made.media[i], m) {
			how[i], any = sdp.Replace, true
		}
	}
	// "shall remove from the SDP the codecs added to the original offer"
	send, err := sdp.Strip(body, func(i int, f sdp.Format) bool {
		if how[i] == sdp.Replace || media[i].Type != "audio" {
			return false
		}
		for _, o := range made.media[i].Formats() {
			if o.Same(f) {
				return false
			}
		}
		return true
	})
	if err != nil {
		return nil, used, err
	}
	if !any {
		// "no transcoding at the IMS-AGW is required and the IMS-ALG will
		// configure the IMS-AGW accordingly": the offer as it was, with the
		// tags it had. lab: temp/pcscf-testing/swap-14 (2026-12-05) — sent with
		// the answerer's tag, rtpengine 13.2.1.1 gave that side new ports; the
		// callee kept sending to the ports in the offer, and its audio was lost.
		if _, err = t.OfferAgain(made.to, made.body, rtpengine.Transcode{}); err != nil {
			return nil, used, err
		}
	}
	reply, err := t.Answer(send)
	if err != nil {
		return nil, used, err
	}
	out, err = sdp.Merge(send, reply, func(i int) sdp.Codecs { return how[i] })
	if err != nil {
		return nil, used, err
	}
	sent, err := sdp.Parse(out)
	if err != nil {
		return nil, used, err
	}
	for i := range sent {
		if how[i] != sdp.Replace {
			continue
		}
		a, b := Speech(sent[i]), Speech(media[i])
		if a == "" {
			return nil, used, ErrNoCodec
		}
		used = [2]string{a, b}
	}
	x.note(offerer, other, used, nil)
	return out, used, nil
}

func (x *Transcoding) note(offerer, other string, used [2]string, err error) {
	if err != nil {
		return
	}
	a, b := [2]string{offerer, other}, [2]string{other, offerer}
	x.agreed[a], x.agreed[b] = true, true
	x.legs[a], x.legs[b] = used[0], used[1]
}

// Speech returns the first speech codec of a media.
func Speech(m sdp.Media) string {
	for _, f := range m.Formats() {
		if f.Speech() {
			return f.Name
		}
	}
	return ""
}

// FirstSpeech returns the first speech codec of the media in use.
func FirstSpeech(list []sdp.Media) string {
	for _, m := range list {
		if v := Speech(m); m.Type == "audio" && m.Port != 0 && v != "" {
			return v
		}
	}
	return ""
}
