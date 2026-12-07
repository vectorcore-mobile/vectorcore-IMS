package pcscf

import (
	"fmt"
	"time"

	"vectorcore-ims/internal/sip"
)

// Session timers. TS 24.229 §5.2.7.2 and §5.2.7.3 — the P-CSCF may require the
// periodic refreshment of a session "to avoid hung states in the P-CSCF", with
// the proxy procedures of RFC 4028 §8. A call whose BYE never reached us (it
// went around us, or was lost) then ends when its session expires, and with it
// the Rx session and the media server's call. Seen in the lab on 2026-12-05:
// five calls were held for good after their BYE went around the P-CSCF, and a
// phone's later calls had no audio.

// refreshAsk is what we passed on in a session refresh request. RFC 4028 §8.1 —
// remembered for the duration of the transaction.
type refreshAsk struct {
	seconds  uint32 // the Session-Expires value passed on
	uacTimer bool   // the request had Supported: timer
}

// askRefresh is RFC 4028 §8.1 for an INVITE or UPDATE: we make sure that a
// Session-Expires is in the request, no longer than Settings.SessionInterval.
// It returns nil when we ask for nothing: session timers are off, or the
// request's Session-Expires or Min-SE cannot be read, so it goes on unchanged.
func (p *PCSCF) askRefresh(m *sip.Message) *refreshAsk {
	if p.cfg().SessionInterval == 0 || m.Method != "INVITE" && m.Method != "UPDATE" {
		return nil
	}
	// RFC 4028 §5 — Min-SE is 90 s when absent, and never less.
	floor := uint32(sip.MinSessionExpires)
	switch m.Count("Min-SE") {
	case 0:
	case 1:
		n, err := sip.ParseMinSE(m.Get("Min-SE"))
		if err != nil {
			return nil
		}
		floor = max(floor, n)
	default:
		return nil
	}
	want := max(uint32(p.cfg().SessionInterval/time.Second), floor)
	var se sip.SessionExpires
	switch m.Count("Session-Expires") {
	case 0:
		// "MAY insert", with no refresher parameter.
		se.Seconds = want
	case 1:
		var err error
		if se, err = sip.ParseSessionExpires(m.Get("Session-Expires")); err != nil {
			return nil
		}
		switch {
		case se.Seconds < floor:
			se.Seconds = floor // "MUST increase ... equal to Min-SE"
		case se.Seconds > want:
			se.Seconds = want // "MAY reduce", not below Min-SE; refresher unchanged
		}
	default:
		return nil
	}
	m.Set("Session-Expires", se.String())
	return &refreshAsk{seconds: se.Seconds, uacTimer: hasTag(m, "Supported", "timer")}
}

// subsequentRefresh is askRefresh for a request inside a dialog. Only a
// confirmed leg has a session to refresh: an UPDATE before the 2xx to the
// INVITE (preconditions, RFC 3312) is passed on unchanged.
func (p *PCSCF) subsequentRefresh(m *sip.Message, d *dialog, far string) *refreshAsk {
	if !p.store.confirmed(d, far) {
		return nil
	}
	return p.askRefresh(m)
}

// refreshAnswered is RFC 4028 §8.2 for a response to a request askRefresh saw.
// tag names the far side of the leg. Only a 2xx changes the session expiration
// (RFC 4028 §10).
func (p *PCSCF) refreshAnswered(d *dialog, tag string, ask *refreshAsk, r *sip.Message, local bool) {
	if ask == nil || local || r.StatusCode < 200 || r.StatusCode >= 300 {
		return
	}
	var secs uint32 // 0: the session does not expire
	switch v := r.Get("Session-Expires"); {
	case v != "":
		se, err := sip.ParseSessionExpires(v)
		if err != nil || r.Count("Session-Expires") > 1 {
			// Ending a call that may be alive is worse than holding a dead one.
			p.log.Warn("Session-Expires of a 2xx is not readable: the session does not expire", "call_id", d.callID, "value", v)
			break
		}
		secs = se.Seconds
	case ask.uacTimer:
		// The UAS does not support session timers and the UAC does: we are the
		// first such proxy on the way back. "MUST insert" the value we passed
		// on with refresher=uac, and Require: timer.
		r.Set("Session-Expires", fmt.Sprintf("%d;refresher=uac", ask.seconds))
		if !hasTag(r, "Require", "timer") {
			r.Add("Require", "timer")
		}
		secs = ask.seconds
	default:
		// Neither side supports session timers: "There is no session
		// expiration for this session." (TS 24.229 §5.2.7.2 NOTE 1)
	}
	// "the time when the 2xx response is forwarded upstream, plus the session
	// interval": this response goes on as soon as we return.
	p.store.sessionExpires(d, tag, time.Duration(secs)*time.Second)
}

// sessionExpires sets when the session of a confirmed leg expires, replacing
// the time set before (RFC 4028 §8.2 "MUST update any existing session
// expiration"); 0 means it does not expire. Before the 2xx to the INVITE there
// is no session to expire.
//
// TS 24.229 §5.2.8.3 — when it expires the stored information is deleted, and
// the PCRF told (NOTE). RFC 4028 §8.3 — a proxy "MUST NOT send a BYE".
func (s *store) sessionExpires(d *dialog, tag string, life time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	l := d.legs[tag]
	if d.removed || l == nil || !l.confirmed {
		return
	}
	if l.session != nil {
		l.session.Stop()
		l.session = nil
	}
	if life <= 0 {
		return
	}
	var t *time.Timer
	t = time.AfterFunc(life, func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if l.session != t || d.legs[tag] != l {
			return
		}
		s.log.Warn("session not refreshed in time", "dialog", short(d.token), "call_id", d.callID, "interval", life)
		s.dropLeg(d, tag, "session expired")
	})
	l.session = t
}

// confirmed reports whether the leg to the far side tag has had its 2xx.
func (s *store) confirmed(d *dialog, tag string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	l := d.legs[tag]
	return l != nil && l.confirmed
}
