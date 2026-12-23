package scscf

import (
	"net/netip"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"vectorcore-ims/internal/sip"
)

// callerSide is the next hop towards the caller: an entity that
// record-routed below us.
var callerSide = netip.MustParseAddrPort("198.51.100.21:5060")

const prot = `Digest username="` + private + `", realm="` + realm + `", uri="sip:` + realm + `", nonce="", response="", integrity-protected="yes"`

// established sets up a call to the registered user, from a caller whose
// side record-routed below us; it returns after the 200 reached the caller.
func (r *rig) established(sessionExpires string) {
	r.t.Helper()
	r.registered("c1", ue)
	r.requests()
	inv := r.invite("sip:+15550100@ims.example.net", "<sip:scscf.ims.example.net:6060;lr>", "<sip:+15550199@ims.example.net>",
		"Record-Route", "<sip:198.51.100.21:5060;lr>")
	fwd, _ := r.deliver(icscf, inv)
	if len(fwd) != 1 {
		r.t.Fatalf("forwarded %d", len(fwd))
	}
	rr, _ := fwd[0].m.List("Record-Route")
	extra := []string{"Contact", "<" + ue + ">",
		"Record-Route", "<sip:term@pcscf.ims.example.net;lr>, " + strings.Join(rr, ", ")}
	if sessionExpires != "" {
		extra = append(extra, "Session-Expires", sessionExpires)
	}
	r.answerAS(fwd[0], 200, extra...)
	if code := r.final(); code != 200 {
		r.t.Fatalf("caller got %d", code)
	}
	if r.dialogCount() != 1 {
		r.t.Fatalf("%d dialogs", r.dialogCount())
	}
}

// byes returns the BYEs sent, answering each 200.
func (r *rig) byes() (toCallee, toCaller *sent) {
	r.t.Helper()
	for _, q := range r.requests() {
		if q.m.Method != "BYE" {
			continue
		}
		q := q
		switch q.dest.Addr {
		case pcscf:
			toCallee = &q
		case callerSide:
			toCaller = &q
		}
		r.answerAS(q, 200)
	}
	return
}

// TS 24.229 §5.4.1.4.1 step 5 and §5.4.5.1.2 3), 4): the called user
// deregisters; both sides get a BYE built from the stored dialog.
func TestReleaseOnDeregistration(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		r.established("")
		if d := r.send(r.register("c1", ue, 0, prot)); d.StatusCode != 200 {
			t.Fatalf("deregistration: %d", d.StatusCode)
		}
		synctest.Wait()
		callee, caller := r.byes()
		if callee == nil || caller == nil {
			t.Fatalf("BYEs: to callee %v, to caller %v", callee, caller)
		}
		b := callee.m
		if b.RequestURI != ue || b.Get("Route") != "<sip:term@pcscf.ims.example.net;lr>" ||
			!strings.Contains(b.Get("From"), "tag=a") || !strings.Contains(b.Get("To"), "tag=as") ||
			b.Get("CSeq") != "2 BYE" || !strings.Contains(b.Get("Reason"), "cause=480") {
			t.Errorf("BYE to the called user: %s", b.Bytes())
		}
		b = caller.m
		if b.RequestURI != ue || b.Get("Route") != "<sip:198.51.100.21:5060;lr>" ||
			!strings.Contains(b.Get("From"), "tag=as") || !strings.Contains(b.Get("To"), "tag=a") {
			t.Errorf("BYE to the calling user: %s", b.Bytes())
		}
		synctest.Wait()
		if r.dialogCount() != 0 || r.s.Released.Load() != 1 {
			t.Errorf("%d dialogs left, %d released", r.dialogCount(), r.s.Released.Load())
		}
	})
}

// callerBye is the caller's BYE in the call of established.
func (r *rig) callerBye() *sip.Message {
	bye := r.invite("sip:198.51.100.77:5060", "<sip:scscf.ims.example.net:6060;lr;leg=term>, <sip:term@pcscf.ims.example.net;lr>", "")
	bye.Method = "BYE"
	bye.Set("CSeq", "2 BYE")
	id, from := r.lastCallID()
	bye.Set("Call-ID", id)
	bye.Set("From", from)
	bye.Set("To", "<sip:+15550100@ims.example.net>;tag=as")
	return bye
}

// §5.4.5.2 — a BYE through us ends the dialog on a 2xx. RFC 3261 §15.1.1 —
// also on 481, 408 or no answer. Other failures leave it: after a 401 or 407
// the BYE comes again.
func TestDialogEndsByBYE(t *testing.T) {
	for _, c := range []struct {
		name       string
		code, left int
	}{{"200", 200, 0}, {"481", 481, 0}, {"408", 408, 0}, {"no answer", 0, 0}, {"407", 407, 1}, {"500", 500, 1}} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := newRig(t)
				r.established("")
				fwd, _ := r.deliver(callerSide, r.callerBye())
				if len(fwd) != 1 {
					t.Fatalf("BYE forwarded %d", len(fwd))
				}
				if c.code != 0 {
					r.answerAS(fwd[0], c.code)
				} else {
					time.Sleep(63 * r.s.cfg().Timers.T1)
					synctest.Wait()
					if r.dialogCount() != 1 {
						t.Error("dialog gone before timer F")
					}
					time.Sleep(2 * r.s.cfg().Timers.T1)
					synctest.Wait()
				}
				if n := r.dialogCount(); n != c.left {
					t.Errorf("%d dialogs left, want %d", n, c.left)
				}
			})
		})
	}
}

// RFC 3261 §15.1.1 is about BYE: another request that gets 481 or 408 leaves
// the dialog until its sender's BYE (§12.2.1.2).
func TestDialogStaysAfterRefusedUpdate(t *testing.T) {
	for _, code := range []int{481, 408} {
		synctest.Test(t, func(t *testing.T) {
			r := newRig(t)
			r.established("")
			upd := r.callerBye()
			upd.Method = "UPDATE"
			upd.Set("CSeq", "2 UPDATE")
			fwd, _ := r.deliver(callerSide, upd)
			if len(fwd) != 1 {
				t.Fatalf("UPDATE forwarded %d", len(fwd))
			}
			r.answerAS(fwd[0], code)
			if r.dialogCount() != 1 {
				t.Errorf("dialog gone after UPDATE got %d", code)
			}
		})
	}
}

// RFC 4028 §8 — the session timer runs out without a refresh.
func TestDialogExpires(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		r.established("1800;refresher=uac")
		time.Sleep(1801 * time.Second)
		synctest.Wait()
		if r.dialogCount() != 0 {
			t.Errorf("%d dialogs left", r.dialogCount())
		}
	})
}

// §5.4.5.1.3 — a request in a dialog being released gets 481.
func TestReleasing481(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		r.established("")
		r.send(r.register("c1", ue, 0, prot))
		synctest.Wait()
		r.requests() // the BYEs, not answered
		upd := r.invite("sip:198.51.100.77:5060", "<sip:scscf.ims.example.net:6060;lr;leg=term>, <sip:term@pcscf.ims.example.net;lr>", "")
		upd.Method = "UPDATE"
		upd.Set("CSeq", "3 UPDATE")
		id, from := r.lastCallID()
		upd.Set("Call-ID", id)
		upd.Set("From", from)
		upd.Set("To", "<sip:+15550100@ims.example.net>;tag=as")
		if _, code := r.deliver(callerSide, upd); code != 481 {
			t.Errorf("UPDATE: %d", code)
		}
		// No answer to the BYEs: the dialog goes when they time out (timer F).
		time.Sleep(33 * time.Second)
		synctest.Wait()
		if r.dialogCount() != 0 {
			t.Errorf("%d dialogs left after the BYEs timed out", r.dialogCount())
		}
	})
}

// lastCallID is the Call-ID and From of the one dialog held.
func (r *rig) lastCallID() (string, string) {
	r.s.dlgMu.Lock()
	defer r.s.dlgMu.Unlock()
	for _, d := range r.s.dialogs {
		return d.callID, d.from
	}
	return "", ""
}

func (r *rig) dialogCount() int {
	r.s.dlgMu.Lock()
	defer r.s.dlgMu.Unlock()
	return len(r.s.dialogs)
}
