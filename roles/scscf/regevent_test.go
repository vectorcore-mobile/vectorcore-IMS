package scscf

import (
	"encoding/xml"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"vectorcore-ims/internal/sip"
	"vectorcore-ims/internal/transport"
)

var pcscf = netip.MustParseAddrPort("198.51.100.10:5060")

// subscribeReq builds a reg event SUBSCRIBE. fromUE: as the phone sends it
// through the P-CSCF (Record-Route, its own identity asserted); otherwise as
// the P-CSCF sends it (its Path URI asserted).
func (r *rig) subscribeReq(aor, pai string, fromUE bool, expires int, extra ...string) *sip.Message {
	r.seq++
	r.nsub++
	s := fmt.Sprintf("SUBSCRIBE %s SIP/2.0\r\nVia: SIP/2.0/UDP %s;branch=z9hG4bKs%d\r\nMax-Forwards: 69\r\n"+
		"From: <%s>;tag=sub%d\r\nTo: <%s>\r\nCall-ID: sub%d\r\nCSeq: 1 SUBSCRIBE\r\nEvent: reg\r\nExpires: %d\r\n"+
		"P-Asserted-Identity: <%s>\r\nP-Charging-Vector: icid-value=sub%d\r\n",
		aor, pcscf, r.seq, pai, r.nsub, aor, r.nsub, expires, pai, r.nsub)
	if fromUE {
		s += "Record-Route: <sip:rr@198.51.100.10:5060;lr>\r\nContact: <" + ue + ">\r\n"
	} else {
		s += "Contact: <sip:tok@198.51.100.10:5060>\r\nAccept: application/reginfo+xml\r\n"
	}
	for i := 0; i+1 < len(extra); i += 2 {
		s += extra[i] + ": " + extra[i+1] + "\r\n"
	}
	m, err := sip.ParseDatagram([]byte(s + "Content-Length: 0\r\n\r\n"))
	if err != nil {
		r.t.Fatal(err)
	}
	return m
}

// subscribe delivers a SUBSCRIBE from the P-CSCF and returns our response.
func (r *rig) subscribe(m *sip.Message) *sip.Message {
	r.t.Helper()
	r.l.HandleSIP(transport.Source{Network: "udp", Remote: pcscf, Local: self}, m)
	synctest.Wait()
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.out) != 1 {
		r.t.Fatalf("sent %d responses", len(r.out))
	}
	out := r.out[0]
	r.out = nil
	return out
}

// notifies returns the NOTIFYs sent since the last call.
func (r *rig) notifies() []sent {
	var out []sent
	for _, q := range r.requests() {
		if q.m.Method == "NOTIFY" {
			out = append(out, q)
		}
	}
	return out
}

func doc(t *testing.T, m *sip.Message) xmlReginfo {
	t.Helper()
	var d xmlReginfo
	if err := xml.Unmarshal(m.Body, &d); err != nil {
		t.Fatalf("reginfo: %v\n%s", err, m.Body)
	}
	return d
}

// find returns the <registration> of an AOR.
func (d xmlReginfo) find(aor string) *xmlRegistration {
	for i := range d.Registrations {
		if d.Registrations[i].AOR == aor {
			return &d.Registrations[i]
		}
	}
	return nil
}

// TS 24.229 §5.4.2.1.1, §5.4.2.1.2; RFC 3680; RFC 6665 §4.2.
func TestRegEventFromUE(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		r.registered("c1", ue)
		r.requests()
		// The phone subscribes to its number (an implicit identity) and asks
		// for longer than we allow.
		ok := r.subscribe(r.subscribeReq("sip:+15550100@ims.example.net", "sip:+15550100@ims.example.net", true, 600000))
		if ok.StatusCode != 200 || ok.Get("Expires") != "86400" || ok.Get("Record-Route") != "<sip:rr@198.51.100.10:5060;lr>" || !strings.HasPrefix(ok.Get("Contact"), "<sip:") ||
			ok.Get("P-Charging-Vector") == "" {
			t.Fatalf("200: %s", ok.Bytes())
		}
		n := r.notifies()
		if len(n) != 1 || n[0].dest.Addr != pcscf {
			t.Fatalf("NOTIFYs: %d", len(n))
		}
		m := n[0].m
		toTag := sip.NameAddr{}
		toTag, _ = sip.ParseNameAddr(ok.Get("To"))
		if m.RequestURI != ue || m.Get("Route") != "<sip:rr@198.51.100.10:5060;lr>" || m.Get("Event") != "reg" ||
			m.Get("Subscription-State") != "active;expires=86400" || m.Get("Call-ID") != "sub1" ||
			!strings.HasSuffix(m.Get("From"), ";tag="+toTag.Tag()) || !strings.HasSuffix(m.Get("To"), ";tag=sub1") ||
			m.Get("Content-Type") != "application/reginfo+xml" || m.Get("P-Charging-Vector") != "icid-value=sub1" {
			t.Errorf("NOTIFY: %s", m.Bytes())
		}
		d := doc(t, m)
		// The registered identity is barred: left out. The others were
		// registered implicitly: "created".
		if d.Version != 0 || d.State != "full" || len(d.Registrations) != 2 || d.find(public) != nil {
			t.Fatalf("document: %s", m.Body)
		}
		tel := d.find("tel:+15550100")
		if tel == nil || tel.State != "active" || len(tel.Contacts) != 1 || tel.Contacts[0].URI != ue ||
			tel.Contacts[0].Event != "created" || tel.Contacts[0].State != "active" || tel.Contacts[0].CallID != "c1" {
			t.Fatalf("tel: %+v", tel)
		}
		var icsi bool
		for _, p := range tel.Contacts[0].Params {
			icsi = icsi || p.Name == "+g.3gpp.icsi-ref" && p.Value == "urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel"
		}
		if !icsi {
			t.Errorf("unknown-param: %+v", tel.Contacts[0].Params)
		}
		r.answerAS(n[0], 200)

		// A reregistration: a NOTIFY with the next version, still active.
		prot := `Digest username="` + private + `", realm="` + realm + `", uri="sip:` + realm + `", nonce="", response="", integrity-protected="yes"`
		r.send(r.register("c1", ue, 600, prot))
		n = r.notifies()
		if len(n) != 1 || doc(t, n[0].m).Version != 1 || doc(t, n[0].m).find("tel:+15550100").State != "active" {
			t.Fatalf("after reregistration: %v", n)
		}
		r.answerAS(n[0], 200)

		// Deregistration: terminated, "unregistered"; the subscription ends.
		r.send(r.register("c1", ue, 0, prot))
		n = r.notifies()
		if len(n) != 1 || n[0].m.Get("Subscription-State") != "terminated;reason=noresource" {
			t.Fatalf("after deregistration: %v", n)
		}
		tel = doc(t, n[0].m).find("tel:+15550100")
		if tel.State != "terminated" || len(tel.Contacts) != 1 || tel.Contacts[0].State != "terminated" || tel.Contacts[0].Event != "unregistered" {
			t.Errorf("terminated: %+v", tel)
		}
		if len(r.s.watches) != 0 || len(r.s.subs) != 0 || len(r.s.public) != 0 {
			t.Errorf("held: %d watches, %d subscribers, %d identities", len(r.s.watches), len(r.s.subs), len(r.s.public))
		}
	})
}

// §5.4.1.2.2 step 4A, §5.4.2.1.2 NOTE 2 — the phone registers from a new
// contact address: the P-CSCF's subscription for the old registration learns
// that the old contact is gone, so the P-CSCF ends that registration
// (lab 2026-12-05: phones showed twice in the P-CSCF registrations table).
func TestRegEventNewContact(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		r.registered("c1", ue)
		r.requests()
		ok := r.subscribe(r.subscribeReq("sip:+15550100@ims.example.net", "sip:term@pcscf.ims.example.net", false, 4199))
		if ok.StatusCode != 200 || ok.Get("Expires") != "4199" {
			t.Fatalf("P-CSCF subscription: %d", ok.StatusCode)
		}
		for _, q := range r.notifies() {
			r.answerAS(q, 200)
		}
		const ue2 = "sip:198.51.100.88:5060"
		r.registered("c2", ue2)
		n := r.notifies()
		if len(n) != 1 || n[0].m.Get("Subscription-State") == "" || strings.HasPrefix(n[0].m.Get("Subscription-State"), "terminated") {
			t.Fatalf("NOTIFYs after the new contact: %v", n)
		}
		tel := doc(t, n[0].m).find("tel:+15550100")
		var oldGone, newActive bool
		for _, c := range tel.Contacts {
			oldGone = oldGone || c.URI == ue && c.State == "terminated" && c.Event == "unregistered"
			newActive = newActive || c.URI == ue2 && c.State == "active"
		}
		if tel.State != "active" || !oldGone || !newActive || len(tel.Contacts) != 2 {
			t.Errorf("document: %s", n[0].m.Body)
		}
	})
}

// §5.4.2.1.1 0), 1); RFC 3680 §4.5.
func TestRegEventRefused(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		if c := r.subscribe(r.subscribeReq("sip:+15550100@ims.example.net", "sip:+15550100@ims.example.net", true, 600)).StatusCode; c != 480 {
			t.Errorf("not registered: %d", c)
		}
		r.registered("c1", ue)
		r.requests()
		for name, c := range map[string]struct {
			m    *sip.Message
			want int
		}{
			"stranger":        {r.subscribeReq("sip:+15550100@ims.example.net", "sip:+15550199@ims.example.net", true, 600), 403},
			"barred identity": {r.subscribeReq("sip:+15550100@ims.example.net", public, true, 600), 403},
			"other P-CSCF":    {r.subscribeReq("sip:+15550100@ims.example.net", "sip:term@pcscf2.ims.example.net", false, 600), 403},
			"unknown AOR":     {r.subscribeReq("sip:+15550199@ims.example.net", "sip:+15550100@ims.example.net", true, 600), 480},
			"accept":          {r.subscribeReq("sip:+15550100@ims.example.net", "sip:+15550100@ims.example.net", true, 600, "Accept", "application/pidf+xml"), 406},
		} {
			if got := r.subscribe(c.m).StatusCode; got != c.want {
				t.Errorf("%s: %d", name, got)
			}
		}
		if len(r.notifies()) != 0 {
			t.Error("NOTIFY after a refusal")
		}
	})
}

// RFC 6665 §4.2.1.4, §4.2.2 — refresh, unsubscribe, expiry, failed NOTIFY.
func TestRegEventLifetime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		r.registered("c1", ue)
		r.requests()
		ok := r.subscribe(r.subscribeReq("sip:+15550100@ims.example.net", "sip:term@pcscf.ims.example.net", false, 600))
		r.notifies()
		contact, _ := sip.ParseNameAddr(ok.Get("Contact"))
		to, _ := sip.ParseNameAddr(ok.Get("To"))
		inDialog := func(cseq, expires int) *sip.Message {
			m := r.subscribeReq(contact.URI, "sip:term@pcscf.ims.example.net", false, expires)
			m.Set("To", "<sip:+15550100@ims.example.net>;tag="+to.Tag())
			m.Set("From", "<sip:term@pcscf.ims.example.net>;tag=sub1")
			m.Set("Call-ID", "sub1")
			m.Set("CSeq", fmt.Sprintf("%d SUBSCRIBE", cseq))
			return m
		}
		if c := r.subscribe(inDialog(2, 300)); c.StatusCode != 200 || c.Get("Expires") != "300" {
			t.Fatalf("refresh: %d", c.StatusCode)
		}
		if n := r.notifies(); len(n) != 1 || n[0].m.Get("Subscription-State") != "active;expires=300" {
			t.Fatalf("NOTIFY after refresh: %v", n)
		}
		if c := r.subscribe(inDialog(2, 300)); c.StatusCode != 500 {
			t.Errorf("old CSeq: %d", c.StatusCode)
		}
		if c := r.subscribe(inDialog(3, 0)); c.StatusCode != 200 {
			t.Fatalf("unsubscribe: %d", c.StatusCode)
		}
		if n := r.notifies(); len(n) != 1 || n[0].m.Get("Subscription-State") != "terminated;reason=timeout" {
			t.Fatalf("NOTIFY after unsubscribe: %v", n)
		}
		if c := r.subscribe(inDialog(4, 300)); c.StatusCode != 481 {
			t.Errorf("after unsubscribe: %d", c.StatusCode)
		}

		// Expiry: no refresh.
		r.subscribe(r.subscribeReq("sip:+15550100@ims.example.net", "sip:term@pcscf.ims.example.net", false, 120))
		for _, q := range r.notifies() {
			r.answerAS(q, 200)
		}
		time.Sleep(121 * time.Second)
		if n := r.notifies(); len(n) != 1 || n[0].m.Get("Subscription-State") != "terminated;reason=timeout" || len(r.s.watches) != 0 {
			t.Fatalf("after expiry: %v, %d left", n, len(r.s.watches))
		}

		// A NOTIFY answered 481 ends the subscription.
		r.subscribe(r.subscribeReq("sip:+15550100@ims.example.net", "sip:term@pcscf.ims.example.net", false, 600))
		n := r.notifies()
		failed := r.s.NotifyFailed.Load()
		r.answerAS(n[0], 481)
		if len(r.s.watches) != 0 || r.s.NotifyFailed.Load() != failed+1 {
			t.Errorf("after 481: %d left", len(r.s.watches))
		}
	})
}

// RFC 3261 §12.2.2 — the NOTIFYs of a subscription go out in CSeq order, also
// when the later one is ready first, and without waiting for an answer.
func TestNotifyOrder(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		r.registeredWatched()
		r.requests()
		var w *watch
		for _, x := range r.s.watches {
			w = x
		}
		w.sub.mu.Lock()
		first, second := r.s.notifyFor(w, nil, ""), r.s.notifyFor(w, nil, "")
		w.sub.mu.Unlock()
		go r.s.sendNotify(second)
		if got := r.requests(); len(got) != 0 {
			t.Fatalf("%s sent before the one before it", got[0].m.Get("CSeq"))
		}
		go r.s.sendNotify(first)
		got := r.requests()
		if len(got) != 2 || got[0].m.Get("CSeq") != first.m.Get("CSeq") || got[1].m.Get("CSeq") != second.m.Get("CSeq") {
			t.Fatalf("%d NOTIFYs, want the two in order", len(got))
		}
	})
}
