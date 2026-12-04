package pcscf

import (
	"testing"
	"testing/synctest"

	"vectorcore-ims/internal/diameter/codec"
)

func TestRestorationIMSI(t *testing.T) {
	for v, want := range map[string]string{
		`IMSI="001010123456789"`:     "001010123456789",
		` imsi = "001010123456789" `: "001010123456789",
		`IMSI=001010123456789`:       "",
		`IMSI="0010A"`:               "",
		`IMSI=""`:                    "",
		`noresponse`:                 "",
		`other="1"`:                  "",
	} {
		got, ok := restorationIMSI(v)
		if got != want || ok != (want != "") {
			t.Errorf("%s: %q %v", v, got, ok)
		}
	}
}

func FuzzRestorationIMSI(f *testing.F) {
	f.Add(`IMSI="001010123456789"`)
	f.Add(`noresponse`)
	f.Fuzz(func(t *testing.T, v string) {
		if got, ok := restorationIMSI(v); ok && (got == "" || len(got) > len(v)) {
			t.Errorf("%q gave %q", v, got)
		}
	})
}

// restores counts restoration requests the PCRF got, and returns the IMSI of the last.
func (p *pcrf) restores() (n int, imsi string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, m := range p.got {
		if a := m.FindAVP(533, codec.Vendor3GPP); a != nil {
			if v, _ := a.Uint32(); v == 2 {
				n++
				sub, _ := codec.DecodeGrouped(m.FindAVP(443, 0))
				if len(sub) == 2 {
					imsi = string(sub[1].Data)
				}
			}
		}
	}
	return
}

// unknownCall is an INVITE from the S-CSCF for a phone we have no binding for.
func unknownCall(r *rig, extra ...string) []sent {
	mt := request("INVITE", sAddr.String(), append([]string{"Route", "<sip:gone@" + self.String() + ";lr>", "Contact", "<sip:198.18.25.105>"}, extra...)...)
	mt.RequestURI = "sip:198.18.3.99:5060"
	return r.in(sAddr, "udp", mt)
}

// TS 24.229 §5.2.6.4.1, TS 23.380 §5.5.2 — no binding, Restoration-Info with
// an IMSI: the PCRF is asked to restore the phone, and the call gets 404.
func TestRestoration(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, f := rxRig(t, func(s *Settings) { s.RxNoAnswer, s.RxRestoration, s.APN = rxContinue, true, "ims" }, &pcrf{code: 2001})
		if got := r.to(unknownCall(r, "Restoration-Info", `IMSI="001010123456789"`), sAddr); got.StatusCode != 404 {
			t.Errorf("call got %d, want 404", got.StatusCode)
		}
		synctest.Wait()
		if n, imsi := f.restores(); n != 1 || imsi != "001010123456789" {
			t.Errorf("%d restoration requests, IMSI %q", n, imsi)
		}
		// Without Restoration-Info: 404 only (HSS-based restoration).
		if got := r.to(unknownCall(r, "Call-ID", "two"), sAddr); got.StatusCode != 404 {
			t.Errorf("call without the header got %d", got.StatusCode)
		}
		synctest.Wait()
		if n, _ := f.restores(); n != 1 {
			t.Errorf("%d restoration requests, want still 1", n)
		}
	})
}

// With the setting off, nothing is sent to the PCRF; the call still gets 404.
func TestRestorationOff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, f := rxRig(t, func(s *Settings) { s.RxNoAnswer = rxContinue }, &pcrf{code: 2001})
		if got := r.to(unknownCall(r, "Restoration-Info", `IMSI="001010123456789"`), sAddr); got.StatusCode != 404 {
			t.Errorf("call got %d, want 404", got.StatusCode)
		}
		synctest.Wait()
		if n, _ := f.restores(); n != 0 {
			t.Errorf("%d restoration requests with the setting off", n)
		}
	})
}

// TS 24.229 §7.2.11.6 — the IMSI never reaches a phone, setting on or off.
func TestRestorationInfoRemoved(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, nil)
		r.register()
		mt := request("INVITE", sAddr.String(), "Route", r.path(), "Contact", "<sip:198.18.25.105>", "Restoration-Info", `IMSI="001010123456789"`)
		mt.RequestURI = "sip:198.18.3.50:5060"
		if got := r.to(r.in(sAddr, "udp", mt), phone); got.Get("Restoration-Info") != "" {
			t.Errorf("Restoration-Info reached the phone: %s", got.Get("Restoration-Info"))
		}
	})
}
