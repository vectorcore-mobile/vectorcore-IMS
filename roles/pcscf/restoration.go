package pcscf

import (
	"errors"
	"strings"

	"vectorcore-ims/internal/rx"
	"vectorcore-ims/internal/sip"
)

// restorationIMSI reads the IMSI from a Restoration-Info header field value
// (TS 24.229 table 7.2.11-1: "IMSI" EQUAL quoted-string). The name is a token,
// so case does not matter (RFC 3261 §7.3.1).
//
// OPEN: TS 24.229 does not say what the IMSI looks like. Only digits are taken
// here; the format in TS 23.003 has not been checked yet.
func restorationIMSI(v string) (string, bool) {
	name, value, ok := strings.Cut(v, "=")
	if !ok || !strings.EqualFold(strings.TrimSpace(name), "IMSI") {
		return "", false
	}
	value = strings.TrimSpace(value)
	if len(value) < 3 || value[0] != '"' || value[len(value)-1] != '"' {
		return "", false
	}
	value = value[1 : len(value)-1]
	if strings.Trim(value, "0123456789") != "" {
		return "", false
	}
	return value, true
}

// restore is TS 24.229 §5.2.6.4.1 and TS 23.380 §5.5.2 step 5: a request for
// a phone we do not know carries the IMSI in Restoration-Info, so the PCRF is
// asked to make the phone connect again. It does not wait for the answer:
// the 404 goes back at once (step 3 does not wait for steps 5 and 6).
func (p *PCSCF) restore(m *sip.Message) {
	v := m.Get("Restoration-Info")
	if v == "" || !p.cfg().RxRestoration || p.rx == nil {
		return
	}
	imsi, ok := restorationIMSI(v)
	if !ok {
		p.log.Warn("restoration not started: Restoration-Info has no usable IMSI", "call_id", m.Get("Call-ID"))
		return
	}
	callID := m.Get("Call-ID")
	go func() {
		// The IMSI is not logged: it identifies the subscriber (TS 24.229 §7.2.11.6).
		switch err := p.rx.Restore(imsi, p.cfg().APN); {
		case err == nil:
			p.log.Info("restoration requested from the PCRF", "call_id", callID)
		case errors.Is(err, rx.ErrNotSupported):
			p.log.Warn("restoration requested, but the PCRF does not show support for it", "call_id", callID)
		default:
			p.log.Warn("restoration request failed", "call_id", callID, "err", err)
		}
	}()
}
