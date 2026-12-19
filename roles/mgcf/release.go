package mgcf

import (
	"cmp"
	"fmt"
	"strconv"
	"strings"

	"vectorcore-ims/internal/isup"
	"vectorcore-ims/internal/sip"
)

// Q.850 cause values the MGCF chooses itself.
const (
	causeNormal       = 16  // normal call clearing
	causeNoAnswer     = 19  // no answer from user (user alerted)
	causeBadNumber    = 28  // invalid number format (address incomplete)
	causeUnspecified  = 31  // normal, unspecified
	causeInterworking = 127 // interworking, unspecified
)

// statusOf is TS 29.163 table 9: the SIP status code for a cause value.
// A value that is not in the table gets that of its class's default, as the
// table's "class default" lines say (classes: Q.850 §2.2.5).
func statusOf(c isup.Cause) int {
	switch c.Value {
	case 1, 5:
		return 404
	case 2, 3:
		return 604
	case 4, 38, 43, 46, 65, 91, 127:
		return 500
	case 17:
		return 486
	case 18, 19, 20, 26, 31:
		return 480 // 18, 20: no "ICS call" here (TS 29.163 §7.2.3.1.2.12)
	case 21:
		if c.Location == isup.LocationUser {
			return 603
		}
		return 403
	case 22, 23:
		return 410
	case 24:
		return 433
	case 25:
		return 483
	case 27:
		return 502
	case 28:
		return 484
	case 34, 41, 42, 44, 47, 58:
		// OPEN: 34 is 486 when the diagnostics say "CCBS possible"; not read.
		return 503
	case 50:
		return 488
	case 55, 57:
		return 603
	case 87, 90:
		return 403
	case 88:
		return 606
	case 95:
		return 513
	case 29, 63, 69, 70, 79, 97, 98, 99, 103, 110:
		return 501
	case 102:
		return 504
	case 111:
		return 400
	}
	switch c.Value >> 4 {
	case 0, 1:
		return 480
	case 2:
		return 503
	case 3, 4:
		return 501
	case 5:
		return 513
	case 6:
		return 400
	}
	return 500
}

// causeOf is TS 29.163 table 18: the cause value for a SIP status code, or 0
// for one that is "not interworked" (NOTE 3). §7.2.3.2.19 — 3xx: 127.
func causeOf(code int) uint8 {
	switch code {
	case 404, 485:
		return 1
	case 604:
		return 2
	case 486, 600:
		return 17
	case 480:
		return 20
	case 603, 607:
		return 21
	case 410:
		return 22
	case 433:
		return 24
	case 483:
		return 25
	case 502:
		return 27
	case 484:
		return causeBadNumber
	case 422:
		return causeUnspecified
	case 503:
		return 41
	case 488:
		return 50
	case 403, 417, 501:
		return 79
	case 606:
		return 88
	case 513:
		return 95
	case 408, 504:
		return 102
	case 400, 414, 416, 420, 421:
		return 111
	case 401, 402, 405, 406, 407, 413, 415, 423, 428, 436, 437, 438, 440, 481, 482, 487, 493, 500, 505, 580:
		return causeInterworking
	}
	if code >= 300 && code < 400 {
		return causeInterworking
	}
	return 0
}

// causeText is the definition of a cause value in Q.850 table 1, for the
// reason-text of table 9a.
var causeText = map[uint8]string{
	1: "Unallocated (unassigned) number", 2: "No route to specified transit network", 3: "No route to destination",
	causeNormal: "Normal call clearing", 17: "User busy", 18: "No user responding", causeNoAnswer: "No answer from user (user alerted)",
	20: "Subscriber absent", 21: "Call rejected", 22: "Number changed", 27: "Destination out of order",
	causeBadNumber: "Invalid number format (address incomplete)", causeUnspecified: "Normal, unspecified",
	34: "No circuit/channel available", 38: "Network out of order", 41: "Temporary failure", 42: "Switching equipment congestion",
	47: "Resource unavailable, unspecified", 102: "Recovery on timer expiry", causeInterworking: "Interworking, unspecified",
}

// setReason adds TS 29.163 table 9a, unless the message has a Reason with a
// Q.850 cause already (TS 29.235 §7.3.2: "if a Reason Header field was not
// received"). The location parameter (RFC 8606) is a network option, not used.
func setReason(m *sip.Message, value uint8) {
	if _, ok := reasonCause(m); ok || value == 0 {
		return
	}
	v := fmt.Sprintf("Q.850;cause=%d", value)
	if t := causeText[value]; t != "" {
		v += `;text="` + t + `"`
	}
	m.Add("Reason", v)
}

// reasonCause is TS 29.163 tables 8 and 8a: the cause in a Reason header
// (RFC 3326). §7.2.3.2.13 — a SIP cause 607 is value 21.
func reasonCause(m *sip.Message) (uint8, bool) {
	list, _ := m.List("Reason")
	sip607 := false
	for _, v := range list {
		parts := strings.Split(v, ";")
		for _, p := range parts[1:] {
			name, val, _ := strings.Cut(p, "=")
			if !strings.EqualFold(strings.TrimSpace(name), "cause") {
				continue
			}
			n, err := strconv.ParseUint(strings.TrimSpace(val), 10, 16)
			if err != nil {
				continue
			}
			switch proto := strings.TrimSpace(parts[0]); {
			case strings.EqualFold(proto, "Q.850") && n > 0 && n < 128:
				return uint8(n), true
			case strings.EqualFold(proto, "SIP") && n == 607:
				sip607 = true
			}
		}
	}
	return 21, sip607
}

// released is the cause a BYE, a CANCEL or an error response carries. The
// Reason header comes before the ISUP message (TS 29.235 §7.2.2, §7.3.2).
func released(m *sip.Message, msg *isup.Message) (isup.Cause, bool) {
	if m == nil {
		return isup.Cause{}, false
	}
	var rel isup.Cause
	got := false
	if msg != nil && msg.Type == isup.REL {
		if b, ok := msg.Get(isup.CauseIndicators); ok {
			c, err := isup.DecodeCause(b)
			rel, got = c, err == nil && c.Value != 0
		}
	}
	if v, ok := reasonCause(m); ok {
		if got && rel.Value == v {
			return rel, true // with its location
		}
		return isup.Cause{Location: isup.LocationBeyondInterworking, Value: v}, true
	}
	return rel, got
}

// rel is an ISUP REL. TS 29.163 §7.2.3.1.7 — "The Location Field shall be set
// to network beyond interworking point".
func rel(value uint8) *isup.Message {
	b, _ := isup.Cause{Location: isup.LocationBeyondInterworking, Value: value}.Encode()
	return &isup.Message{Type: isup.REL, Params: []isup.Param{{Code: isup.CauseIndicators, Value: b}}}
}

func setStatus(m *sip.Message, code int) {
	if m.StatusCode != code {
		m.StatusCode, m.Reason = code, cmp.Or(sip.ReasonPhrase(code), "Call Failed")
	}
}
