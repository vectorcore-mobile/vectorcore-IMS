package b2bua

import (
	"fmt"
	"net/url"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"vectorcore-ims/internal/sip"
)

// subscribeReq is alice's SUBSCRIBE outside a dialog.
func subscribeReq(expires int) string {
	return "SUBSCRIBE sip:+15551234@10.0.0.1 SIP/2.0\r\n" +
		"Via: SIP/2.0/TCP 10.0.0.10:5060;branch=z9hG4bKsub1\r\n" +
		"Max-Forwards: 69\r\n" +
		"From: <sip:+15550001@ims.example>;tag=alice1\r\n" +
		"To: <tel:+15551234>\r\n" +
		"Call-ID: alice-sub@10.0.0.10\r\n" +
		"CSeq: 1 SUBSCRIBE\r\n" +
		"Contact: <sip:alice@10.0.0.10:5060;transport=tcp>\r\n" +
		"Event: presence\r\n" +
		fmt.Sprintf("Expires: %d\r\n", expires) +
		"Content-Length: 0\r\n\r\n"
}

// notifyFromBob is bob's NOTIFY in the dialog of the SUBSCRIBE he got.
func notifyFromBob(sub *sip.Message, cseq int, state string) string {
	return bobReq(sub, "NOTIFY", cseq, "Event: presence\r\nSubscription-State: "+state+"\r\n"+
		"Contact: <sip:bob@10.0.0.20:5060;transport=tcp>\r\n", "")
}

func TestSubscribe(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		defer r.e.Close()
		r.alice.send(inAddr, subscribeReq(600))
		sub := r.bob.expect("SUBSCRIBE")
		leaks(t, sub, "10.0.0.10", "alice-sub", "alice1", "z9hG4bKsub1")
		if sub.Get("Contact") != "<sip:10.0.0.2:5060;transport=tcp>" || sub.Get("Event") != "presence" {
			t.Errorf("SUBSCRIBE:\n%s", sub.Bytes())
		}
		// RFC 6665 §4.1.2.4 — the NOTIFY comes before the 2xx.
		r.bob.send(outAddr, notifyFromBob(sub, 1, "active;expires=600"))
		n := r.alice.expect("NOTIFY")
		leaks(t, n, "10.0.0.20", "bob1", sub.Get("Call-ID"))
		if n.Get("Call-ID") != "alice-sub@10.0.0.10" || tagOf(n.Get("To")) != "alice1" ||
			n.RequestURI != "sip:alice@10.0.0.10:5060;transport=tcp" || n.Get("Contact") != "<sip:10.0.0.1:5060;transport=tcp>" {
			t.Errorf("NOTIFY:\n%s", n.Bytes())
		}
		aTag := tagOf(n.Get("From"))
		r.alice.reply(inAddr, n, 200, "", "", "")
		r.bob.expect("200 NOTIFY")
		r.bob.reply(outAddr, sub, 200, "bob1", "Expires: 600", "")
		ok := r.alice.expect("200 SUBSCRIBE")
		if tagOf(ok.Get("To")) != aTag || ok.Get("Contact") != "<sip:10.0.0.1:5060;transport=tcp>" {
			t.Errorf("200 SUBSCRIBE (tag %s):\n%s", aTag, ok.Bytes())
		}
		leaks(t, ok, "10.0.0.20", "bob1")
		// A refresh from alice, inside the dialog.
		r.alice.send(inAddr, strings.Replace(inDialogReq("SUBSCRIBE", 2, aTag, "Event: presence\r\nExpires: 600\r\n", ""),
			"Call-ID: alice-call", "Call-ID: alice-sub", 1))
		ref := r.bob.expect("SUBSCRIBE")
		if ref.RequestURI != "sip:bob@10.0.0.20:5060;transport=tcp" || tagOf(ref.Get("To")) != "bob1" {
			t.Errorf("refresh:\n%s", ref.Bytes())
		}
		r.bob.reply(outAddr, ref, 200, "", "Expires: 600", "")
		r.alice.expect("200 SUBSCRIBE")
		// The subscription ends: the call ends, without BYE.
		r.bob.send(outAddr, notifyFromBob(sub, 2, "terminated;reason=noresource"))
		last := r.alice.expect("NOTIFY")
		r.alice.reply(inAddr, last, 200, "", "", "")
		r.bob.expect("200 NOTIFY")
		if got := r.h.endedWith(); len(got) != 1 || got[0] != "subscription ended" {
			t.Errorf("ended: %v", got)
		}
		r.alice.none()
		r.bob.none()
	})
}

func TestSubscribeExpires(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		defer r.e.Close()
		r.alice.send(inAddr, subscribeReq(60))
		sub := r.bob.expect("SUBSCRIBE")
		r.bob.reply(outAddr, sub, 200, "bob1", "Expires: 60", "")
		r.alice.expect("200 SUBSCRIBE")
		r.bob.send(outAddr, notifyFromBob(sub, 1, "active;expires=60"))
		r.alice.reply(inAddr, r.alice.expect("NOTIFY"), 200, "", "", "")
		r.bob.expect("200 NOTIFY")
		time.Sleep(60*time.Second + 64*timers.T1 - time.Second)
		if got := r.h.endedWith(); len(got) != 0 {
			t.Fatalf("ended early: %v", got)
		}
		time.Sleep(2 * time.Second)
		if got := r.h.endedWith(); len(got) != 1 || got[0] != "subscription ended" {
			t.Errorf("ended: %v", got)
		}
		r.alice.none()
		r.bob.none()
	})
}

func TestSubscribeRefused(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		defer r.e.Close()
		r.alice.send(inAddr, subscribeReq(600))
		sub := r.bob.expect("SUBSCRIBE")
		r.bob.reply(outAddr, sub, 489, "bob1", "", "")
		r.alice.expect("489 SUBSCRIBE")
		if got := r.h.endedWith(); len(got) != 1 {
			t.Errorf("ended: %v", got)
		}
	})
}

// TestReferReplaces: bob, the far end, refers alice to carol with a
// Replaces naming the call itself (as bob knows it); alice gets the IDs she
// knows (RFC 3891, operator decision 2026-12-13).
func TestReferReplaces(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		defer r.e.Close()
		bInv, ok := r.answered()
		aTag := tagOf(ok.Get("To"))
		ourB := tagOf(bInv.Get("From"))
		repl := bInv.Get("Call-ID") + ";to-tag=" + ourB + ";from-tag=bob1"
		r.bob.send(outAddr, bobReq(bInv, "REFER", 1,
			"Refer-To: <sip:carol@carrier.example?Replaces="+url.QueryEscape(repl)+">\r\n"+
				"Target-Dialog: "+bInv.Get("Call-ID")+";local-tag="+ourB+";remote-tag=bob1\r\n"+
				"Contact: <sip:bob@10.0.0.20:5060;transport=tcp>\r\n", ""))
		ref := r.alice.expect("REFER")
		leaks(t, ref, "10.0.0.20", "bob1", bInv.Get("Call-ID"))
		want := "alice-call@10.0.0.10;to-tag=alice1;from-tag=" + aTag
		if ref.Get("Refer-To") != "<sip:carol@carrier.example?Replaces="+hEscape(want)+">" {
			t.Errorf("Refer-To %q, want Replaces %q", ref.Get("Refer-To"), want)
		}
		if td := ref.Get("Target-Dialog"); td != "alice-call@10.0.0.10;local-tag=alice1;remote-tag="+aTag {
			t.Errorf("Target-Dialog %q", td)
		}
		if ref.Get("Contact") != "<sip:10.0.0.1:5060;transport=tcp>" {
			t.Errorf("Contact %q", ref.Get("Contact"))
		}
		r.alice.reply(inAddr, ref, 202, "", "", "")
		r.bob.expect("202 REFER")
		// The refer event comes back in the same dialog.
		r.alice.send(inAddr, inDialogReq("NOTIFY", 11, aTag, "Event: refer\r\nSubscription-State: terminated;reason=noresource\r\n"+
			"Content-Type: message/sipfrag\r\n", "SIP/2.0 200 OK\r\n"))
		n := r.bob.expect("NOTIFY")
		if string(n.Body) != "SIP/2.0 200 OK\r\n" || tagOf(n.Get("To")) != "bob1" {
			t.Errorf("NOTIFY:\n%s", n.Bytes())
		}
		r.bob.reply(outAddr, n, 200, "", "", "")
		r.alice.expect("200 NOTIFY")
		// The INVITE dialog is not ended by the refer subscription.
		if got := r.h.endedWith(); len(got) != 0 {
			t.Errorf("ended: %v", got)
		}
		r.alice.send(inAddr, inDialogReq("BYE", 12, aTag, "", ""))
		r.alice.expect("200 BYE")
		r.bob.expect("BYE")
	})
}

// TestReplacesUnknown: IDs of a dialog not through us cross unchanged.
func TestReplacesUnknown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		defer r.e.Close()
		r.alice.send(inAddr, invite("Replaces: other@x;to-tag=1;from-tag=2\r\n", sdp))
		bInv := r.bob.expect("INVITE")
		if bInv.Get("Replaces") != "other@x;to-tag=1;from-tag=2" {
			t.Errorf("Replaces %q", bInv.Get("Replaces"))
		}
		r.bob.reply(outAddr, bInv, 486, "bob1", "", "")
		r.alice.expect("486 INVITE")
	})
}
