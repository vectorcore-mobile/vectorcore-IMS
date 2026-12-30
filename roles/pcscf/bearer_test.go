package pcscf

import (
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"vectorcore-ims/internal/diameter/codec"
	"vectorcore-ims/internal/rx"
	"vectorcore-ims/internal/sip"
)

const videoLine = "m=video 11770 RTP/AVP 99\r\nb=AS:400\r\na=rtpmap:99 H264/90000\r\n"

// report sends a RAR about one media component; status < 0 sends none.
func (p *pcrf) report(t *testing.T, m *codec.Message, action, media uint32, status int) {
	t.Helper()
	u := func(code, v uint32) *codec.AVP { return codec.NewUint32(code, codec.Vendor3GPP, 0x40, v) }
	list := []*codec.AVP{u(518, media)}
	if status >= 0 {
		list = append(list, u(549, uint32(status)))
	}
	g, _ := codec.NewGrouped(510, codec.Vendor3GPP, 0x40, list)
	req := codec.NewRequest(258, rx.AppID).Add(m.FindAVP(codec.CodeSessionID, 0), u(513, action), g).Build()
	if v, _ := p.c.Handle(req).FindAVP(codec.CodeResultCode, 0).Uint32(); v != 2001 {
		t.Error("RAR answered", v)
	}
	synctest.Wait()
}

// videoCall starts a call with audio and video and returns the INVITE to the core.
func videoCall(r *rig) (inv *sip.Message, phoneSDP string) {
	msgs, _, _ := load(r.t, "volte-iphone-mo-remote-bye.pcap")
	m := msgs[19].Clone()
	phoneSDP = strings.TrimRight(string(m.Body), "\r\n") + "\r\n" + videoLine
	return r.to(r.in(phone, "tcp", withSDP(m, phoneSDP)), sAddr), phoneSDP
}

func byes(r *rig) (n int) {
	for _, s := range callOnly(r.take()) {
		if s.m.Method == "BYE" {
			n++
		}
	}
	return
}

// TS 29.214 §4.4.6.2, TS 24.229 §5.2.8.1.2 1).
func TestBearerReport(t *testing.T) {
	for _, c := range []struct {
		name          string
		action, media uint32
		status        int
		ends          bool
	}{
		{"video released", 4, 2, -1, true},
		{"failed, inactive", 9, 2, 1, true},
		{"failed, old rules active", 9, 2, 0, false},
		{"failed, no status", 9, 2, -1, false}, // operator decision 2026-12-30
		{"media not in the call", 4, 7, -1, false},
		{"another event", 6, 2, -1, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r, f := newRxRig(t, rxContinue)
				inv, _ := videoCall(r)
				r.in(sAddr, "tcp", withSDP(okFor(inv), farSDP+videoLine))
				f.expect(t, 1, 0)
				var actions []uint32
				for _, a := range f.got[0].FindAVPs(513, codec.Vendor3GPP) {
					v, _ := a.Uint32()
					actions = append(actions, v)
				}
				if len(actions) != 2 || actions[0] != 4 || actions[1] != 9 {
					t.Error("asked for", actions)
				}
				f.report(t, f.got[0], c.action, c.media, c.status)
				time.Sleep(900 * time.Millisecond)
				synctest.Wait()
				f.expect(t, 1, 0) // the session goes on during the wait
				if byes(r) != 0 {
					t.Error("released too early")
				}
				time.Sleep(200 * time.Millisecond)
				synctest.Wait()
				if ends := byes(r) != 0; ends != c.ends {
					t.Error("released:", ends)
				}
				if _, str := f.count(); (str == 1) != c.ends {
					t.Error("terminations:", str)
				}
			})
		})
	}
}

// The far side removes the video in time: the call goes on.
func TestBearerLostMediaRemoved(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, f := newRxRig(t, rxContinue)
		inv, phoneSDP := videoCall(r)
		out := r.to(r.in(sAddr, "tcp", withSDP(okFor(inv), farSDP+videoLine)), phone)
		f.report(t, f.got[0], 4, 2, -1)
		rr, _ := uris(out, "Record-Route")
		off := func(s string) string { return strings.Replace(s, "m=video 11770", "m=video 0", 1) }
		re := withSDP(request("INVITE", sAddr.String(), "From", out.Get("To"), "To", out.Get("From"), "Call-ID", out.Get("Call-ID"),
			"Contact", "<sip:198.18.25.106:5060>", "Route", "<"+rr[len(rr)-1]+">"), off(farSDP+videoLine))
		in := r.to(r.in(sAddr, "udp", re), phone)
		r.in(phone, "tcp", withSDP(answer(in, 200), off(phoneSDP)))
		f.expect(t, 2, 0)
		time.Sleep(3 * time.Second)
		synctest.Wait()
		if byes(r) != 0 {
			t.Error("released")
		}
		f.expect(t, 2, 0)
	})
}

// While the call rings, failed resources without a status count as lost
// (TS 29.214 §5.3.48; TS 24.229 §5.2.8.1.1).
func TestBearerFailedWhileRinging(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, f := newRxRig(t, rxContinue)
		inv, _ := videoCall(r)
		r.in(sAddr, "tcp", withSDP(answer(inv, 183), farSDP+videoLine))
		f.report(t, f.got[0], 9, 2, -1)
		time.Sleep(1100 * time.Millisecond)
		synctest.Wait()
		out := callOnly(r.take())
		if c := r.to(out, sAddr); r.to(out, phone).StatusCode != 500 || c.Method != "CANCEL" {
			t.Error("not cancelled")
		}
		f.expect(t, 1, 1)
	})
}
