package pcscf

import (
	"errors"
	"net/netip"
	"strconv"
	"strings"

	"vectorcore-ims/internal/n5"
	"vectorcore-ims/internal/rx"
	"vectorcore-ims/internal/sip"
)

// N5 (Npcf_PolicyAuthorization, TS 29.514) for phones on 5G: the same work as
// Rx, with a PCF. rx.Request carries what was negotiated for both; toN5 turns
// it into service information for N5.
//
// TS 29.513 §7.2.3 — the media components come from SDP by the rules of table
// 7.2.3-1, which are those of TS 29.213 table 6.2.2 used for Rx (mediaFor).

// policySession is one session with a policy server: Rx or N5.
type policySession interface {
	Authorize(rx.Request) error
	End()
}

// rxSession and n5Session are the two kinds.
type rxSession struct{ *rx.Session }

type n5Session struct{ *n5.Session }

func (s rxSession) Authorize(r rx.Request) error { return s.Session.Authorize(r) }

func (s n5Session) Authorize(r rx.Request) error { return s.Session.Authorize(toN5(r)) }

// mediaTypeN5 is TS 29.514 §5.6.3.3, from the TS 29.214 §5.3.19 values that
// mediaFor uses.
var mediaTypeN5 = map[uint32]string{0: "AUDIO", 1: "VIDEO", 2: "DATA", 3: "APPLICATION", 4: "CONTROL", 5: "TEXT", 6: "MESSAGE", mediaOther: "OTHER"}

// flowStatusN5 is TS 29.514 §5.6.3.12, from TS 29.214 §5.3.11.
var flowStatusN5 = map[uint32]string{rx.EnabledUplink: "ENABLED-UPLINK", rx.EnabledDownlink: "ENABLED-DOWNLINK", rx.Enabled: "ENABLED",
	rx.Disabled: "DISABLED", rx.Removed: "REMOVED"}

func widen(v *uint32) *uint64 {
	if v == nil {
		return nil
	}
	n := uint64(*v)
	return &n
}

// toN5 maps the service information. Flow descriptions keep the IPFilterRule
// form: TS 29.514 §5.6.3.2 FlowDescription is "defined in TS 29.214 §5.3.8".
//
// TS 29.514 §5.6.2.3 — the Rx Subscription-Id (SIP URI) has no N5 counterpart;
// supi and gpsi are optional and not known here.
func toN5(r rx.Request) n5.Request {
	out := n5.Request{UE: r.UE, AppID: r.AppID, Several: r.Several, ServiceURN: r.ServiceURN}
	for _, m := range r.Media {
		c := n5.Media{Number: int(m.Number), Type: mediaTypeN5[m.Type], Status: flowStatusN5[m.Status],
			MaxUL: widen(m.MaxUL), MaxDL: widen(m.MaxDL), RR: widen(m.RR), RS: widen(m.RS), Codecs: m.CodecData}
		for _, f := range m.Flows {
			x := n5.Flow{Number: int(f.Number), Descriptions: f.Descriptions}
			if f.RTCP {
				x.Usage = "RTCP" // TS 29.513 table 7.2.3-1, flow usage
			}
			c.Flows = append(c.Flows, x)
		}
		out.Media = append(out.Media, c)
	}
	return out
}

// signallingN5 is TS 29.514 §4.2.2.16: media component 0 with the signalling
// flows between the phone and us, flow usage AF_SIGNALLING, ENABLED, SIP.
//
// The flows are all IP packets between the two addresses, in both directions,
// with no ports.
// OPEN: TS 29.514 §4.2.2.16 asks for "the IP flows of the AF signalling flow"
// and fNum by Annex C (TS 29.214 B.1.1), which numbers flows of SDP media.
// Which ports (IPsec protected ports, the TCP connection, the unprotected
// port) and which flow number are meant? Not yet verified; one flow numbered
// 1 that covers them all is sent.
func signallingN5(ue, us netip.Addr) n5.Request {
	descs := []string{"permit in ip from " + ue.String() + " to " + us.String(), "permit out ip from " + us.String() + " to " + ue.String()}
	return n5.Request{UE: ue, Signalling: true, Media: []n5.Media{{Number: 0, Flows: []n5.Flow{
		{Number: 1, Descriptions: descs, Usage: "AF_SIGNALLING", Status: "ENABLED", SigProtocol: "SIP"}}}}}
}

// onNR reports whether a REGISTER says the phone is on NR (5G radio):
// P-Access-Network-Info with a 3GPP-NR access type (TS 24.229 §7.2A.4, table
// 7.2A.4-1). fromUE has already removed a network-provided one.
func onNR(m *sip.Message) bool {
	list, err := m.List("P-Access-Network-Info")
	if err != nil {
		return false
	}
	for _, v := range list {
		t, _, _ := strings.Cut(v, ";")
		if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(t)), "3GPP-NR") {
			return true
		}
	}
	return false
}

// useN5 reports whether a registration's sessions go over N5 rather than Rx.
//
// OPEN: no specification says how a P-CSCF with both Rx and N5 picks one for
// a phone (TS 23.228 §6.3, TS 29.513 §7.2 speak of "Rx or N5"). Local policy,
// operator decision 2026-12-07: by the access type of the phone's last
// REGISTER — NR uses N5, anything else Rx. With only one of them on, every
// phone uses it. A phone that moves between LTE and NR keeps the choice of its
// last REGISTER.
func (p *PCSCF) useN5(r *registration) bool {
	switch {
	case p.n5 == nil:
		return false
	case p.rx == nil:
		return true
	}
	p.store.mu.Lock()
	defer p.store.mu.Unlock()
	return r.nr
}

// newPolicySession opens a call's session with the policy server of its phone,
// or returns nil when there is none.
func (p *PCSCF) newPolicySession(d *dialog) policySession {
	if p.useN5(d.reg) {
		return n5Session{p.n5.NewSession(func(cause string) { p.mediaLost(d, "N5 "+cause, p.cfg().N5ReleaseWait) })}
	}
	if p.rx != nil {
		s := p.rx.NewSession(func(cause uint32) {
			p.mediaLost(d, "Rx abort cause "+strconv.FormatUint(uint64(cause), 10), p.cfg().RxReleaseWait)
		})
		s.OnEvent(func(e rx.Event) { p.mediaEvent(d, e) })
		return rxSession{s}
	}
	return nil
}

// refusedN5 is refused for N5.
func (p *PCSCF) refusedN5(d *dialog, err error) (refused, known bool) {
	var no *n5.Refused
	switch {
	case errors.As(err, &no):
		return true, true
	case errors.Is(err, n5.ErrNoAnswer) && d.emergency != "":
		return p.cfg().Emergency.N5NoAnswer == rxReject, true
	case errors.Is(err, n5.ErrNoAnswer):
		return p.cfg().N5NoAnswer == rxReject, true
	}
	return false, false
}

// UseN5 turns N5 on. It must be called before the first message.
func (p *PCSCF) UseN5(c *n5.Client) error {
	if p.cfg().N5NoAnswer != rxContinue && p.cfg().N5NoAnswer != rxReject {
		return errors.New("n5.no_answer must be continue or reject")
	}
	p.n5 = c
	return nil
}

// watchSignallingN5 is watchSignalling for a phone on N5 (TS 29.514
// §4.2.2.16). The PCF tells us when the PDU session ends (§4.2.5.3), which
// takes the signalling path with it.
func (p *PCSCF) watchSignallingN5(r *registration) {
	var s *n5.Session
	s = p.n5.NewSession(func(cause string) { p.signallingTerminated(r, n5Session{s}, cause) })
	ps := n5Session{s}
	r.signal = ps
	q := signallingN5(r.place.ueAddr(), p.cfg().Addr.Addr())
	p.store.mu.Unlock()
	go func() {
		err := s.Authorize(q)
		if err == nil {
			p.log.Info("signalling path watched", "reg", short(r.token), "over", "N5")
			return
		}
		p.log.Warn("signalling path not watched", "reg", short(r.token), "over", "N5", "err", err)
		p.endSignal(r, ps)
	}()
}

// signallingTerminated handles a termination request from the PCF for the
// signalling session (TS 29.514 §4.2.5.3). PDU_SESSION_TERMINATION: the PDU
// session is gone, and the signalling path with it.
//
// OPEN: TS 29.514 §4.2.5.3 — do ALL_SDF_DEACTIVATION or PS_TO_CS_HO also mean a
// lost signalling path? Not yet verified; they only end the session here.
func (p *PCSCF) signallingTerminated(r *registration, s policySession, cause string) {
	if cause == "PDU_SESSION_TERMINATION" {
		p.signallingLost(r, s, "PDU session terminated, reported by the PCF")
		return
	}
	p.endSignal(r, s)
}
