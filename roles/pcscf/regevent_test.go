package pcscf

import (
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"vectorcore-ims/internal/sip"
)

const contactURI = "sip:198.18.3.50:5060"

// registerSub registers and returns the SUBSCRIBE we sent.
func (r *rig) registerSub() *sip.Message {
	r.t.Helper()
	r.register()
	for _, s := range r.out {
		if s.m.Method == "SUBSCRIBE" && s.d.Addr == icscf1 {
			return s.m
		}
	}
	r.t.Fatal("no SUBSCRIBE sent")
	return nil
}

func notifyFor(sub *sip.Message, seq int, state, body string) *sip.Message {
	c, _ := sip.ParseNameAddr(sub.Get("Contact"))
	m := request("NOTIFY", sAddr.String(), "From", sub.Get("To")+";tag=far", "To", sub.Get("From"), "Call-ID", sub.Get("Call-ID"),
		"CSeq", fmt.Sprint(seq, " NOTIFY"), "Event", "reg", "Subscription-State", state, "Contact", "<sip:scscf."+home+":5060>",
		"P-Charging-Vector", "icid-value=theirs;orig-ioi=other", "Content-Type", "application/reginfo+xml",
		"Content-Length", fmt.Sprint(len(body)))
	m.RequestURI = c.URI
	m.Body = []byte(body)
	return m
}

// one builds a document about one identity.
func one(version int, state, aor, regState, contact, conState, event string) string {
	return fmt.Sprintf(`<reginfo xmlns="urn:ietf:params:xml:ns:reginfo" version="%d" state="%s"><registration aor="%s" id="a" state="%s">`+
		`<contact id="c" state="%s" event="%s"><uri>%s</uri></contact></registration></reginfo>`, version, state, aor, regState, conState, event, contact)
}

func ends(version int, event string) string {
	doc := ""
	for _, id := range []string{"sip:+00002940266@" + home, "tel:+00002940266", "sip:000000007666793@" + home} {
		doc += fmt.Sprintf(`<registration aor="%s" id="x" state="terminated"><contact id="c" state="terminated" event="%s"><uri>%s;alias=1</uri></contact></registration>`, id, event, contactURI)
	}
	return fmt.Sprintf(`<reginfo version="%d" state="full">%s</reginfo>`, version, doc)
}

func (r *rig) ids() (out []string) {
	for _, id := range r.p.store.source(at(phone)).identities {
		out = append(out, id.URI)
	}
	return
}

func TestSubscribe(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, nil)
		sub := r.registerSub()
		reg := r.p.store.source(at(phone))
		want := map[string]string{"Event": "reg", "To": "<sip:+00002940266@" + home + ">",
			"P-Asserted-Identity": "<sip:" + reg.token + "@pcscf." + home + ":5060>", "Expires": "3840"}
		for h, v := range want {
			if sub.Get(h) != v {
				t.Errorf("%s: %q, want %q", h, sub.Get(h), v)
			}
		}
		if sub.RequestURI != "sip:+00002940266@"+home || !strings.HasPrefix(sub.Get("From"), "<sip:pcscf."+home+":5060>") ||
			!strings.Contains(sub.Get("P-Charging-Vector"), "orig-ioi="+type1IOI(home)) || strings.Contains(sub.Get("P-Charging-Vector"), "term-ioi") {
			t.Errorf("%s", sub.Bytes())
		}
		// A refresh by the phone does not subscribe again.
		r.take()
		m := r.to(r.in(phone, "udp", registerRequest()), icscf1)
		msgs, _, _ := load(t, "volte-iphone-mo-remote-bye.pcap")
		ok := msgs[10].Clone()
		v, _ := m.List("Via")
		ok.SetList("Via", v)
		ok.Set("CSeq", m.Get("CSeq"))
		for _, s := range r.in(icscf1, "udp", ok) {
			if s.m.Method == "SUBSCRIBE" {
				t.Error("subscribed twice")
			}
		}
	})
}

// pcap: testdata/pcaps/volte-iphone-mo-remote-bye.pcap frame 17
func TestNotifyWithCapturedDocument(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, nil)
		sub := r.registerSub()
		msgs, _, _ := load(t, "volte-iphone-mo-remote-bye.pcap")
		n := r.to(r.in(sAddr, "udp", notifyFor(sub, 4, "active;expires=86400", string(msgs[16].Body))), sAddr)
		if n.StatusCode != 200 || n.Get("P-Charging-Vector") != "icid-value=theirs;orig-ioi=other;term-ioi="+type1IOI(home) {
			t.Errorf("%s", n.Bytes())
		}
		if len(r.ids()) != 3 {
			t.Errorf("identities: %v", r.ids())
		}
	})
}

func TestNetworkSignsPhoneOff(t *testing.T) {
	for _, event := range []string{"rejected", "deactivated", "unregistered", "expired", "probation"} {
		synctest.Test(t, func(t *testing.T) {
			r := newRig(t, nil)
			sub := r.registerSub()
			path := r.path()
			if r.to(r.in(sAddr, "udp", notifyFor(sub, 1, "terminated;reason=noresource", ends(1, event))), sAddr).StatusCode != 200 {
				t.Error("no 200")
			}
			if c := r.to(r.in(sAddr, "udp", request("MESSAGE", sAddr.String(), "Route", path)), sAddr).StatusCode; c != 404 {
				t.Errorf("%s: still reachable (%d)", event, c)
			}
			if c := r.to(r.in(phone, "udp", request("MESSAGE", phone.String(), "Route", "<"+scscf+">")), phone).StatusCode; c != 403 {
				t.Errorf("%s: can still send (%d)", event, c)
			}
			time.Sleep(time.Minute)
			if n, _ := r.p.Counts(); n != 0 || r.subs() != 0 {
				t.Errorf("%s: left behind", event)
			}
		})
	}
}

func TestNotifyChangesIdentities(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, nil)
		sub := r.registerSub()
		send := func(seq int, doc string) []sent {
			return r.in(sAddr, "udp", notifyFor(sub, seq, "active;expires=7200", doc))
		}
		const extra = "sip:extra@" + home
		send(1, one(1, "full", extra, "active", contactURI, "active", "created"))
		if len(r.ids()) != 4 {
			t.Errorf("not added: %v", r.ids())
		}
		send(2, one(2, "partial", extra, "active", "sip:198.18.9.9:5060", "terminated", "rejected"))
		if len(r.ids()) != 4 {
			t.Error("another phone's sign-off was used")
		}
		send(3, one(1, "partial", extra, "active", contactURI, "terminated", "rejected"))
		if len(r.ids()) != 4 {
			t.Error("old document was used")
		}
		send(4, one(3, "partial", extra, "active", contactURI, "terminated", "rejected"))
		if len(r.ids()) != 3 {
			t.Error("not removed")
		}
		again := false
		for _, s := range send(5, one(7, "partial", extra, "active", contactURI, "active", "created")) {
			again = again || s.m.Method == "SUBSCRIBE"
		}
		if !again {
			t.Error("documents were missed, but no refresh was sent")
		}
	})
}

func TestNotifyRefused(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, nil)
		sub := r.registerSub()
		for name, c := range map[string]struct {
			header, value string
			code          int
		}{
			"call":  {"Call-ID", "other", 481},
			"tag":   {"To", "<sip:x@y>;tag=no", 481},
			"event": {"Event", "presence", 489},
		} {
			m := notifyFor(sub, 1, "active", ends(1, "rejected"))
			m.Set(c.header, c.value)
			if got := r.to(r.in(sAddr, "udp", m), sAddr).StatusCode; got != c.code {
				t.Errorf("%s: %d", name, got)
			}
		}
		// A phone can not sign another one off.
		for _, s := range r.in(phone, "udp", notifyFor(sub, 1, "active", ends(1, "rejected"))) {
			if s.m.StatusCode == 200 {
				t.Error("NOTIFY from a phone accepted")
			}
		}
		if len(r.ids()) != 3 {
			t.Error("a refused NOTIFY changed something")
		}
		r.in(sAddr, "udp", notifyFor(sub, 5, "active;expires=100", ""))
		if c := r.to(r.in(sAddr, "udp", notifyFor(sub, 4, "active", ends(1, "rejected"))), sAddr).StatusCode; c != 500 {
			t.Errorf("old CSeq: %d", c)
		}
	})
}

func TestSubscriptionRefresh(t *testing.T) {
	for life, want := range map[int]time.Duration{1000: 500 * time.Second, 2000: 1400 * time.Second} {
		synctest.Test(t, func(t *testing.T) {
			r := newRig(t, nil)
			sub := r.registerSub()
			r.in(icscf1, "udp", answer(sub, 200, "Expires", fmt.Sprint(life)))
			r.in(sAddr, "udp", notifyFor(sub, 1, "active", ""))
			time.Sleep(want - 100*time.Millisecond)
			if len(r.take()) != 0 {
				t.Error("too early")
			}
			time.Sleep(200 * time.Millisecond) // before the first resend
			m := r.to(r.take(), sAddr)
			if m.Method != "SUBSCRIBE" || tagOf(m, "To") != "far" || m.Get("CSeq") != "2 SUBSCRIBE" {
				t.Errorf("%s", m.Bytes())
			}
			// 481: start again with a new dialog.
			n := r.to(r.in(sAddr, "udp", answer(m, 481)), icscf1)
			if n.Get("Call-ID") == sub.Get("Call-ID") {
				t.Error("same dialog used again")
			}
		})
	}
}

func TestSubscriptionWithoutNotify(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, nil)
		r.in(icscf1, "udp", answer(r.registerSub(), 200, "Expires", "7200"))
		time.Sleep(33 * time.Second)
		if r.subs() != 0 {
			t.Error("timer N did not end it")
		}
		if n, _ := r.p.Counts(); n != 1 {
			t.Error("the phone must stay registered")
		}
	})
}

func TestEarlyMediaRemoved(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, nil)
		r.register()
		to := r.to(r.in(sAddr, "udp", request("INVITE", sAddr.String(), "Route", r.path(), "Contact", "<sip:198.18.25.105>", "P-Early-Media", "supported")), phone)
		if to.Count("P-Early-Media") != 1 {
			t.Error("the caller's header must reach the phone")
		}
		if r.to(r.in(phone, "udp", answer(to, 183, "P-Early-Media", "sendrecv")), sAddr).Count("P-Early-Media") != 0 {
			t.Error("the phone's header got through")
		}
	})
}

func FuzzReginfo(f *testing.F) {
	f.Add([]byte(ends(1, "rejected")))
	f.Fuzz(func(_ *testing.T, b []byte) {
		d, err := readReginfo(b)
		if err != nil {
			return
		}
		u, _ := sip.ParseURI(contactURI)
		p := &PCSCF{store: newStore(slog.New(slog.DiscardHandler))}
		reg := &registration{contact: u}
		p.apply(&subscription{reg: reg}, d)
		for _, id := range reg.identities {
			if strings.ContainsAny(id.String(), "\r\n") {
				panic("line break in a header")
			}
		}
		if reg.expiry != nil {
			reg.expiry.Stop()
		}
	})
}

func (r *rig) subs() int {
	r.p.store.mu.Lock()
	defer r.p.store.mu.Unlock()
	return len(r.p.store.subs)
}
