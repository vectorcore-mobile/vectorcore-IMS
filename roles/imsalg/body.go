package imsalg

import (
	"strings"

	"vectorcore-ims/internal/multipart"
	"vectorcore-ims/internal/sip"
)

// IsSDP reports whether the whole body of m is a session description.
func IsSDP(m *sip.Message) bool {
	ct, _, _ := strings.Cut(m.Get("Content-Type"), ";")
	return len(m.Body) > 0 && strings.EqualFold(strings.TrimSpace(ct), "application/sdp")
}

// SessionPart finds the session description in m: the whole body, or one part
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
func SessionPart(m *sip.Message) (desc []byte, put func([]byte), skip string) {
	if IsSDP(m) {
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
