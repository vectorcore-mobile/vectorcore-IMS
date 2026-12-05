package scscf

import (
	"encoding/binary"
	"os"
	"strings"
	"testing"
	"testing/synctest"

	"vectorcore-ims/internal/sip"
	"vectorcore-ims/internal/transport"
)

// frame returns the SIP message of one frame of an anonymised capture
// (tools/anonymize_pcap.py writes raw IPv4).
func frame(t *testing.T, name string, n int) *sip.Message {
	t.Helper()
	b, err := os.ReadFile("../../testdata/pcaps/" + name)
	if err != nil {
		t.Fatal(err)
	}
	for i, b := 1, b[24:]; len(b) >= 16; i++ {
		size := int(binary.LittleEndian.Uint32(b[8:]))
		ip := b[16 : 16+size]
		b = b[16+size:]
		if i != n {
			continue
		}
		data := ip[28:] // UDP
		if ip[9] == 6 {
			data = ip[40:] // TCP
		}
		m, err := sip.ParseDatagram(data)
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	t.Fatalf("no frame %d", n)
	return nil
}

// IMS AKA without IPsec (docs/quirks.md): TS 24.229 §5.4.1.1 items 9 and 10
// run the IMS AKA procedures.
func TestAKAWithoutIPsec(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		// pcap: volte-iphone-mo-remote-bye.pcap frame 3 — the iPhone's first
		// REGISTER, with no integrity-protected.
		m := frame(t, "volte-iphone-mo-remote-bye.pcap", 3)
		if p := sip.DigestGet(m.Get("Authorization"), "integrity-protected"); p != "" {
			t.Fatalf("capture has integrity-protected=%q", p)
		}
		r.l.HandleSIP(transport.Source{Network: "udp", Remote: icscf, Local: self}, m)
		synctest.Wait()
		r.mu.Lock()
		got := r.out
		r.out = nil
		r.mu.Unlock()
		if len(got) != 1 || got[0].StatusCode != 401 {
			t.Fatalf("captured REGISTER: %v", got)
		}

		// Through our P-CSCF without IPsec (TS 24.229 §5.2.2.1 4B).
		r2 := newRig(t)
		first := strings.Replace(unprotected(), `, integrity-protected="no"`, "", 1)
		c := r2.send(r2.register("c1", ue, 600, first))
		if c.StatusCode != 401 {
			t.Fatalf("first REGISTER: %d", c.StatusCode)
		}
		pending := strings.Replace(answer(t, c, xres), `integrity-protected="yes"`, `integrity-protected="ip-assoc-pending"`, 1)
		if ok := r2.send(r2.register("c1", ue, 600, pending)); ok.StatusCode != 200 {
			t.Fatalf("challenge response: %d", ok.StatusCode)
		}
		yes := `Digest username="` + private + `", realm="` + realm + `", uri="sip:` + realm + `", nonce="", response="", integrity-protected="ip-assoc-yes"`
		if re := r2.send(r2.register("c1", ue, 600, yes)); re.StatusCode != 200 || len(r2.h.mar) != 1 {
			t.Fatalf("reregistration: %d, %d MARs", re.StatusCode, len(r2.h.mar))
		}
		// A wrong response is refused as with IPsec.
		c = r2.send(r2.register("c2", ue, 600, first))
		bad := strings.Replace(answer(t, c, "wrong"), `integrity-protected="yes"`, `integrity-protected="ip-assoc-pending"`, 1)
		if r2.send(r2.register("c2", ue, 600, bad)).StatusCode != 403 {
			t.Error("wrong response accepted")
		}
		// No parameter at all on the response (Kamailio's P-CSCF, frame 9): checked.
		c = r2.send(r2.register("c3", ue, 600, first))
		none := strings.Replace(answer(t, c, xres), `, integrity-protected="yes"`, "", 1)
		if r2.send(r2.register("c3", ue, 600, none)).StatusCode != 200 {
			t.Error("response without integrity-protected")
		}
		// "ip-assoc-pending" with no challenge pending is challenged.
		if r2.send(r2.register("c4", ue, 600, pending)).StatusCode != 401 {
			t.Error("ip-assoc-pending without a challenge")
		}
	})
}
