package pcscf

import (
	"fmt"
	"net/netip"
	"strings"

	"vectorcore-ims/internal/rx"
	"vectorcore-ims/internal/sdp"
)

// mediaTypes is TS 29.214 §5.3.19.
var mediaTypes = map[string]uint32{"audio": 0, "video": 1, "data": 2, "application": 3, "control": 4, "text": 5, "message": 6}

const mediaOther = 0xFFFFFFFF

// mediaFor derives service information from an offer and its answer
// (TS 29.213 §6.2, TS 29.214 Annex A.1). both remembers which components had
// flows in both directions.
//
// OPEN: TS 29.213 §6.2 — media over TCP (table 6.2.2, NOTE 8 and 9) is left out
// until a service here uses it. b=TIAS and a=bw-info are optional and not used.
func mediaFor(offer, answer []sdp.Media, offerFromUE bool, both map[uint32]bool) (out []rx.Media, skipped []string) {
	for i, a := range answer {
		if i >= len(offer) {
			break // RFC 3264 §6 — the answer has as many lines as the offer
		}
		o := offer[i]
		n := uint32(i + 1) // position of the "m=" line
		if o.PSTN || a.PSTN {
			continue // table 6.2.1: circuit-switched media is not included
		}
		m := rx.Media{Number: n, Type: mediaOther}
		if t, ok := mediaTypes[a.Type]; ok {
			m.Type = t
		}
		if a.Port == 0 {
			m.Status = rx.Removed
			out = append(out, m)
			continue
		}
		up, down := o, a
		if !offerFromUE {
			up, down = a, o
		}
		// Table 6.2.2 — "RTP/AVP" is UDP.
		if p := strings.ToUpper(a.Proto); !strings.HasPrefix(p, "RTP/") && !strings.HasPrefix(p, "UDP") {
			skipped = append(skipped, "transport "+a.Proto)
			continue
		}
		if !up.Addr.IsValid() || !down.Addr.IsValid() {
			skipped = append(skipped, "no usable address")
			continue
		}
		// NOTE 5 (6.2.1), NOTE 4 (6.2.2) — from the answer, but inactive also
		// from the offer.
		dir := a.Direction
		if o.Direction == "inactive" {
			dir = "inactive"
		}
		mux := o.RTCPMux && a.RTCPMux
		// Seen from the phone: which way does the media go?
		upOnly := dir == "sendonly" && !offerFromUE || dir == "recvonly" && offerFromUE
		downOnly := dir == "recvonly" && !offerFromUE || dir == "sendonly" && offerFromUE
		switch {
		case mux:
			m.Status = rx.Enabled
		case upOnly:
			m.Status = rx.EnabledUplink
		case downOnly:
			m.Status = rx.EnabledDownlink
		case dir == "inactive":
			m.Status = rx.Disabled
		default:
			m.Status = rx.Enabled
		}
		m.MaxUL, m.MaxDL = bandwidth(down, mux), bandwidth(up, mux)
		// NOTE 6 — the answer is applicable, if available.
		m.RR, m.RS = value(a, "RR"), value(a, "RS")

		// NOTE 3 (6.2.2) — both directions stay once they were there.
		if !upOnly && !downOnly {
			both[n] = true
		}
		rtp := rx.Flow{}
		if !downOnly || both[n] || mux {
			rtp.Descriptions = append(rtp.Descriptions, uplink(up.Addr, down.Addr, down.Port))
		}
		if !upOnly || both[n] || mux {
			rtp.Descriptions = append(rtp.Descriptions, downlink(down.Addr, up.Addr, up.Port))
		}
		rtp.Number = 1
		m.Flows = []rx.Flow{rtp}
		if !mux && up.RTCPPort != 0 && down.RTCPPort != 0 && strings.HasPrefix(strings.ToUpper(a.Proto), "RTP/") {
			rtcp := rx.Flow{RTCP: true, Number: 2, Descriptions: []string{uplink(up.RTCPAddr, down.RTCPAddr, down.RTCPPort),
				downlink(down.RTCPAddr, up.RTCPAddr, up.RTCPPort)}}
			m.Flows = append(m.Flows, rtcp)
			// Numbered by rising downlink destination port.
			if up.RTCPPort < up.Port {
				m.Flows[0].Number, m.Flows[1].Number = 2, 1
			}
		}
		m.CodecData = []string{codecData(o, offerFromUE, "offer"), codecData(a, !offerFromUE, "answer")}
		out = append(out, m)
	}
	return out, skipped
}

func value(m sdp.Media, name string) *uint32 {
	if v, ok := m.Bandwidth[name]; ok {
		n := uint32(v)
		return &n
	}
	return nil
}

// bandwidth is Max-Requested-Bandwidth of table 6.2.1 for UDP, in bit/s. Without
// b=AS nothing is supplied.
func bandwidth(m sdp.Media, mux bool) *uint32 {
	as, ok := m.Bandwidth["AS"]
	if !ok {
		return nil
	}
	v := as * 1000
	if mux {
		rr, ok1 := m.Bandwidth["RR"]
		rs, ok2 := m.Bandwidth["RS"]
		if ok1 || ok2 {
			v += rr + rs
		} else {
			v = as * 1050
		}
	}
	if v > 0xFFFFFFFF {
		return nil // would need Extended-Max-Requested-BW (TS 29.214 §4.4.10)
	}
	n := uint32(v)
	return &n
}

// source is the source of a filter. For IPv6 it is wildcarded (table 6.2.2).
// RFC 6733 §4.3.1 — IPFilterRule.
func source(a netip.Addr) string {
	if a.Is4() {
		return a.String()
	}
	return "any"
}

// uplink and downlink carry no source port (table 6.2.2). 17 is UDP.
func uplink(ue, far netip.Addr, port uint16) string {
	return fmt.Sprintf("permit in 17 from %s to %s %d", source(ue), far, port)
}

func downlink(far, ue netip.Addr, port uint16) string {
	return fmt.Sprintf("permit out 17 from %s to %s %d", source(far), ue, port)
}

// codecData is TS 29.214 §5.3.7.
func codecData(m sdp.Media, fromUE bool, kind string) string {
	dir := "downlink"
	if fromUE {
		dir = "uplink"
	}
	var b strings.Builder
	b.WriteString(dir + "\n" + kind + "\n" + m.Line + "\n")
	for _, l := range m.Lines {
		switch {
		case l == "a=sendrecv", l == "a=recvonly", l == "a=sendonly", l == "a=inactive", strings.HasPrefix(l, "a=bw-info"),
			strings.HasPrefix(l, "b=AS:"), strings.HasPrefix(l, "b=RS:"), strings.HasPrefix(l, "b=RR:"):
			continue // need not be included
		}
		b.WriteString(l + "\n")
	}
	return b.String()
}
