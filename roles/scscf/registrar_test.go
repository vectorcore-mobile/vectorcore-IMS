package scscf

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"vectorcore-ims/internal/cx"
	"vectorcore-ims/internal/resolve"
	"vectorcore-ims/internal/sip"
	"vectorcore-ims/internal/transport"
	"vectorcore-ims/internal/txn"
)

var (
	self   = netip.MustParseAddrPort("198.51.100.30:6060")
	icscf  = netip.MustParseAddrPort("198.51.100.20:5060")
	timers = txn.Timers{T1: 500 * time.Millisecond, T2: 4 * time.Second, T4: 5 * time.Second, D: 32 * time.Second}
)

const (
	realm   = "ims.example.net"
	private = "001010000000001@ims.example.net"
	public  = "sip:001010000000001@ims.example.net"
	xres    = "0123456789abcdef"
)

// The profile: the registered identity is barred (as many HSSs provision the
// IMSI-based one), the tel URI is the default for P-Associated-URI.
const userData = `<IMSSubscription><PrivateID>` + private + `</PrivateID><ServiceProfile>
<PublicIdentity><BarringIndication>1</BarringIndication><Identity>` + public + `</Identity></PublicIdentity>
<PublicIdentity><Identity>tel:+15550100</Identity><Extension><Extension><DisplayName>A "B"</DisplayName></Extension></Extension></PublicIdentity>
<PublicIdentity><Identity>sip:+15550100@ims.example.net</Identity></PublicIdentity>
</ServiceProfile></IMSSubscription>`

type fakeHSS struct {
	mu   sync.Mutex
	mar  []cx.AuthRequest
	sar  []cx.AssignRequest
	n    byte
	fail bool
	data string // User-Data; userData when ""
	// assign, if set, may answer an SAR instead (ok true).
	assign func(q cx.AssignRequest) (a cx.AssignAnswer, err error, ok bool)
}

func (f *fakeHSS) MultimediaAuth(q cx.AuthRequest) (cx.AuthAnswer, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.mar = append(f.mar, q)
	if f.fail {
		return cx.AuthAnswer{}, cx.ErrNoAnswer
	}
	f.n++
	return cx.AuthAnswer{Result: cx.Result{Code: 2001}, HSS: "hss1", Vectors: []cx.Vector{{Item: 1, Scheme: cx.AKAScheme,
		RANDAUTN: bytes.Repeat([]byte{f.n}, 32), XRES: []byte(xres), CK: []byte{0xab}, IK: []byte{0xcd}}}}, nil
}

func (f *fakeHSS) ServerAssignment(q cx.AssignRequest) (cx.AssignAnswer, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sar = append(f.sar, q)
	if f.assign != nil {
		if a, err, ok := f.assign(q); ok {
			return a, err
		}
	}
	data := f.data
	if data == "" {
		data = userData
	}
	return cx.AssignAnswer{Result: cx.Result{Code: 2001}, HSS: "hss1", UserData: []byte(data)}, nil
}

func (f *fakeHSS) sars() []cx.AssignmentType {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []cx.AssignmentType
	for _, q := range f.sar {
		out = append(out, q.Type)
	}
	f.sar = nil
	return out
}

type rig struct {
	t    *testing.T
	s    *SCSCF
	h    *fakeHSS
	l    *txn.Layer
	mu   sync.Mutex
	out  []*sip.Message // responses
	reqs []sent         // requests we sent: third-party REGISTERs
	seq  int
	nsub int             // SUBSCRIBEs built, for their Call-IDs and tags
	seen map[string]bool // Via of requests already returned by requests()
}

type sent struct {
	m    *sip.Message
	dest transport.Dest
}

func (r *rig) Send(d transport.Dest, b []byte, _ func(error)) {
	m, err := sip.ParseDatagram(b)
	if err != nil {
		r.t.Errorf("unreadable: %v", err)
		return
	}
	r.mu.Lock()
	if m.IsRequest() {
		r.reqs = append(r.reqs, sent{m, d})
	} else {
		r.out = append(r.out, m)
	}
	r.mu.Unlock()
}

// requests returns the requests sent since the last call, retransmissions left out.
func (r *rig) requests() []sent {
	synctest.Wait()
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []sent
	if r.seen == nil {
		r.seen = map[string]bool{}
	}
	for _, q := range r.reqs {
		k := q.m.Get("Via")
		if !r.seen[k] {
			r.seen[k] = true
			out = append(out, q)
		}
	}
	r.reqs = nil
	return out
}

// noDNS fails every lookup: tests use addresses.
type noDNS struct{}

func (noDNS) LookupNAPTR(_ context.Context, host string) ([]resolve.NAPTR, error) {
	if host == "pcscf.ims.example.net" {
		return nil, nil
	}
	return nil, errors.New("no")
}
func (noDNS) LookupSRV(_ context.Context, _, _, host string) (string, []*net.SRV, error) {
	if host == "pcscf.ims.example.net" {
		return "", nil, nil
	}
	return "", nil, errors.New("no")
}
func (noDNS) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	if host == "pcscf.ims.example.net" { // the host of the P-CSCF's Path
		return []netip.Addr{pcscf.Addr()}, nil
	}
	return nil, errors.New("no")
}

func settings() Settings {
	return Settings{Addr: self, Name: "sip:scscf.ims.example.net:6060", Realm: realm, MinExpires: 60 * time.Second,
		MaxExpires: 3600 * time.Second, DefaultExpires: 600 * time.Second, AuthWait: 4 * time.Minute, UnregisteredKeep: time.Hour,
		Timers: timers, DNSTimeout: time.Second, TrustAS: true, RegEventMaxExpires: 86400 * time.Second,
		TimerC: 181 * time.Second, ASWait: 2 * time.Second, RecordRouteAS: true, ServedUserParams: true, AdminDeregister: true, ReregistrationSAR: true, SCSCFRestoration: true, RestoredExpires: 10 * time.Minute, AKAVersion: AKAVersion1, Restoration: Restoration{Method: RestoreNone}, Trusted: []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")},
		Routing: Routing{ICSCF: "sip:198.51.100.20:5060", HomeDomains: []string{"ims.example.net"},
			Static: []staticRule{{match: regexp.MustCompilePOSIX(`^\+1555`), uri: "sip:{number}@ims.example.net"}}}}
}

func newRig(t *testing.T) *rig {
	r := &rig{t: t, h: &fakeHSS{}}
	log := slog.New(slog.DiscardHandler)
	var err error
	if r.s, err = New(settings(), r.h, noDNS{}, log); err != nil {
		t.Fatal(err)
	}
	if r.l, err = txn.New(txn.Config{SentBy: self, MaxTransactions: 100,
		ServerTimers: func(transport.Source) txn.Timers { return timers }}, r, r.s, log); err != nil {
		t.Fatal(err)
	}
	r.s.Attach(r.l, r)
	return r
}

// send delivers a REGISTER and returns our only response.
func (r *rig) send(m *sip.Message) *sip.Message {
	r.t.Helper()
	r.l.HandleSIP(transport.Source{Network: "udp", Remote: icscf, Local: self}, m)
	synctest.Wait()
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.out) != 1 {
		r.t.Fatalf("sent %d messages", len(r.out))
	}
	out := r.out[0]
	r.out = nil
	return out
}

// register builds a REGISTER as the P-CSCF and I-CSCF pass it on.
func (r *rig) register(callID, contact string, expires int, auth string) *sip.Message {
	r.seq++
	s := fmt.Sprintf("REGISTER sip:ims.example.net SIP/2.0\r\n"+
		"Via: SIP/2.0/UDP %s;branch=z9hG4bK%d\r\nVia: SIP/2.0/UDP 198.51.100.10:5060;branch=z9hG4bKp%d\r\n"+
		"Max-Forwards: 68\r\nFrom: <%s>;tag=f\r\nTo: <%s>\r\nCall-ID: %s\r\nCSeq: %d REGISTER\r\n"+
		"Contact: <%s>;expires=%d;+g.3gpp.icsi-ref=\"urn%%3Aurn-7%%3A3gpp-service.ims.icsi.mmtel\"\r\n"+
		"Path: <sip:term@pcscf.ims.example.net;lr>\r\nAuthorization: %s\r\n"+
		"P-Charging-Vector: icid-value=abc;orig-ioi=visited\r\n"+
		"P-Access-Network-Info: 3GPP-E-UTRAN-FDD;utran-cell-id-3gpp=0010100010019B01\r\nContent-Length: 0\r\n\r\n",
		icscf, r.seq, r.seq, public, public, callID, r.seq, contact, expires, auth)
	m, err := sip.ParseDatagram([]byte(s))
	if err != nil {
		r.t.Fatal(err)
	}
	return m
}

const ue = "sip:198.51.100.77:5060"

func unprotected() string {
	return fmt.Sprintf(`Digest username="%s", realm="%s", uri="sip:%s", nonce="", response="", integrity-protected="no"`, private, realm, realm)
}

// answer is the UE's challenge response to a 401 (RFC 3310 §3.1).
func answer(t *testing.T, r401 *sip.Message, password string) string {
	t.Helper()
	w := r401.Get("WWW-Authenticate")
	nonce := sip.DigestGet(w, "nonce")
	uri := "sip:" + realm
	resp := sip.DigestMD5(private, realm, []byte(password), "REGISTER", uri, nonce, "00000001", "c1", "auth")
	return fmt.Sprintf(`Digest username="%s", realm="%s", uri="%s", nonce="%s", algorithm=AKAv1-MD5, qop=auth, nc=00000001, cnonce="c1", response="%s", integrity-protected="yes"`,
		private, realm, uri, nonce, resp)
}

// registered runs a full initial registration and returns the 200.
func (r *rig) registered(callID, contact string) *sip.Message {
	r.t.Helper()
	c := r.send(r.register(callID, contact, 600000, unprotected()))
	if c.StatusCode != 401 {
		r.t.Fatalf("challenge: %d", c.StatusCode)
	}
	ok := r.send(r.register(callID, contact, 600000, answer(r.t, c, xres)))
	if ok.StatusCode != 200 {
		r.t.Fatalf("challenge response: %d", ok.StatusCode)
	}
	return ok
}

// TS 24.229 §5.4.1.2.1, §5.4.1.2.1A, §5.4.1.2.2, §5.4.1.2.2F.
func TestRegisterAKA(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		c := r.send(r.register("c1", ue, 600000, unprotected()))
		w := c.Get("WWW-Authenticate")
		if c.StatusCode != 401 || sip.DigestGet(w, "realm") != realm || sip.DigestGet(w, "algorithm") != "AKAv1-MD5" ||
			sip.DigestGet(w, "ck") != "ab" || sip.DigestGet(w, "ik") != "cd" || sip.DigestGet(w, "qop") != "auth" ||
			sip.DigestGet(w, "nonce") != base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32)) {
			t.Fatalf("401: %s", c.Bytes())
		}
		if c.Get("P-Charging-Vector") != "icid-value=abc;orig-ioi=visited" {
			t.Errorf("charging vector: %q", c.Get("P-Charging-Vector"))
		}
		q := r.h.mar[0]
		if q.Public != public || q.Private != private || q.ServerName != "sip:scscf.ims.example.net:6060" || q.Items != 1 || q.Scheme != cx.AKAScheme || q.Resync != nil {
			t.Errorf("MAR: %+v", q)
		}
		ok := r.send(r.register("c1", ue, 600000, answer(t, c, xres)))
		if ok.StatusCode != 200 {
			t.Fatalf("200: %s", ok.Bytes())
		}
		if got := r.h.sars(); len(got) != 1 || got[0] != cx.AssignRegistration {
			t.Errorf("SAR: %v", got)
		}
		if r.h.mar[0].HSS != "" {
			t.Error("first MAR named an HSS")
		}
		if ok.Get("Path") != "<sip:term@pcscf.ims.example.net;lr>" {
			t.Errorf("Path: %q", ok.Get("Path"))
		}
		pau, _ := ok.List("P-Associated-URI")
		if strings.Join(pau, ", ") != `"A \"B\"" <tel:+15550100>, <sip:+15550100@ims.example.net>` {
			t.Errorf("P-Associated-URI: %q", pau)
		}
		sr := ok.Get("Service-Route")
		if !strings.HasPrefix(sr, "<sip:scscf.ims.example.net:6060;lr;orig=") {
			t.Errorf("Service-Route: %q", sr)
		}
		if ct := ok.Get("Contact"); !strings.Contains(ct, "expires=3600") || !strings.Contains(ct, "+g.3gpp.icsi-ref") {
			t.Errorf("Contact (expiration reduced to the maximum, parameters kept): %q", ct)
		}
		// A second registration has a different Service-Route (§5.4.1.2.2F c).
		r2 := newRig(t)
		if r2.registered("c9", ue).Get("Service-Route") == sr {
			t.Error("Service-Route reused")
		}
	})
}

// registration.aka_version: what is offered, and which answers are accepted.
// TS 33.203 §6.1.1, TS 24.229 §5.4.1.2.1A c), §5.4.1.2.2 steps 3 b), 4.
func TestAKAVersions(t *testing.T) {
	// reply answers the challenge with one algorithm, as the UE does.
	reply := func(c *sip.Message, alg string, password []byte) string {
		digest := sip.DigestMD5
		if alg == akaV2 {
			digest = sip.DigestSHA256
		}
		nonce, uri := sip.DigestGet(c.Get("WWW-Authenticate"), "nonce"), "sip:"+realm
		return fmt.Sprintf(`Digest username="%s", realm="%s", uri="%s", nonce="%s", algorithm=%s, qop=auth, nc=00000001, cnonce="c1", response="%s", integrity-protected="yes"`,
			private, realm, uri, nonce, alg, digest(private, realm, password, "REGISTER", uri, nonce, "00000001", "c1", "auth"))
	}
	v2pass := sip.AKAv2SHA256Password([]byte(xres), []byte{0xcd}, []byte{0xab})
	synctest.Test(t, func(t *testing.T) {
		for _, c := range []struct {
			version, asked string
			offered        []string // nil: 403
		}{
			{"v1", "", []string{akaV1}},
			{"v1", "AKAv1-MD5", []string{akaV1}},
			{"v1", "AKAv2-SHA-256", nil},
			{"v2", "", []string{akaV2}},
			{"v2", "akav2-sha-256", []string{akaV2}},
			{"v2", "AKAv1-MD5", nil},
			{"both", "", []string{akaV2, akaV1}},
			{"both", "AKAv1-MD5", []string{akaV1}},
			{"both", "AKAv2-SHA-256", []string{akaV2}},
			{"both", "MD5", nil},
		} {
			name := c.version + " asked " + c.asked
			first := unprotected()
			if c.asked != "" {
				first += ", algorithm=" + c.asked
			}
			for _, alg := range []string{akaV1, akaV2} {
				r := newRig(t)
				r.s.cfg().AKAVersion = c.version
				ch := r.send(r.register("c1", ue, 600000, first))
				if c.offered == nil {
					if ch.StatusCode != 403 || len(r.h.mar) != 0 {
						t.Errorf("%s: %d, %d MARs", name, ch.StatusCode, len(r.h.mar))
					}
					continue
				}
				var got []string
				for _, h := range ch.Headers {
					if h.Name != "WWW-Authenticate" {
						continue
					}
					got = append(got, sip.DigestGet(h.Value, "algorithm"))
					if sip.DigestGet(h.Value, "ck") != "ab" || sip.DigestGet(h.Value, "ik") != "cd" || sip.DigestGet(h.Value, "nonce") == "" {
						t.Errorf("%s: %s", name, h.Value)
					}
				}
				if ch.StatusCode != 401 || !slices.Equal(got, c.offered) {
					t.Fatalf("%s: %d offering %q", name, ch.StatusCode, got)
				}
				password, want := []byte(xres), 403
				if alg == akaV2 {
					password = v2pass
				}
				if slices.Contains(c.offered, alg) {
					want = 200
				}
				if ok := r.send(r.register("c1", ue, 600000, reply(ch, alg, password))); ok.StatusCode != want {
					t.Errorf("%s: %s answered %d, want %d", name, alg, ok.StatusCode, want)
				}
			}
		}
		// AKAv2 with the AKAv1 password (XRES alone) is refused.
		r := newRig(t)
		r.s.cfg().AKAVersion = AKAVersionBoth
		ch := r.send(r.register("c1", ue, 600000, unprotected()))
		if no := r.send(r.register("c1", ue, 600000, reply(ch, akaV2, []byte(xres)))); no.StatusCode != 403 {
			t.Errorf("AKAv2 with XRES as the password: %d", no.StatusCode)
		}
	})
}

// §5.4.1.2.3A — a wrong challenge response, or another Call-ID: 403.
func TestRegisterAuthFailed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		c := r.send(r.register("c1", ue, 600000, unprotected()))
		if got := r.send(r.register("other", ue, 600000, answer(t, c, xres))); got.StatusCode != 403 {
			t.Errorf("other Call-ID: %d", got.StatusCode)
		}
		if got := r.send(r.register("c1", ue, 600000, answer(t, c, "wrong"))); got.StatusCode != 403 {
			t.Errorf("wrong response: %d", got.StatusCode)
		}
		if got := r.h.sars(); len(got) != 1 || got[0] != cx.AuthenticationFailure {
			t.Errorf("SAR: %v", got)
		}
		// The challenge is used up.
		if got := r.send(r.register("c1", ue, 600000, answer(t, c, xres))); got.StatusCode != 500 {
			t.Errorf("replayed answer: %d", got.StatusCode)
		}
	})
}

// §5.4.1.2.3A — "auts": new vectors with the stored RAND and the AUTS.
func TestRegisterResync(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		r.send(r.register("c1", ue, 600000, unprotected()))
		auts := bytes.Repeat([]byte{9}, 14)
		auth := fmt.Sprintf(`Digest username="%s", realm="%s", uri="sip:%s", nonce="x", response="", auts="%s", integrity-protected="yes"`,
			private, realm, realm, base64.StdEncoding.EncodeToString(auts))
		c := r.send(r.register("c1", ue, 600000, auth))
		if c.StatusCode != 401 || len(r.h.mar) != 2 {
			t.Fatalf("%d, %d MARs", c.StatusCode, len(r.h.mar))
		}
		if want := append(bytes.Repeat([]byte{1}, 16), auts...); !bytes.Equal(r.h.mar[1].Resync, want) || r.h.mar[1].HSS != "hss1" {
			t.Errorf("resync MAR: %+v", r.h.mar[1])
		}
		if r.send(r.register("c1", ue, 600000, answer(t, c, xres))).StatusCode != 200 {
			t.Error("not registered after the resync")
		}
	})
}

// §5.4.1.2.3 NOTE 2 — an unanswered challenge fails after reg-await-auth;
// TS 29.228 §6.1.2.1 — the HSS is told.
func TestRegisterAuthTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		c := r.send(r.register("c1", ue, 600000, unprotected()))
		time.Sleep(4*time.Minute + time.Second)
		synctest.Wait()
		if got := r.h.sars(); len(got) != 1 || got[0] != cx.AuthenticationTimeout {
			t.Errorf("SAR: %v", got)
		}
		if r.send(r.register("c1", ue, 600000, answer(t, c, xres))).StatusCode != 500 {
			t.Error("late answer accepted")
		}
		if n := len(r.s.subs); n != 0 {
			t.Errorf("%d subscribers held", n)
		}
	})
}

// §5.4.1.2.2 — a reregistration is not challenged; a new contact is (403);
// the registration expires and the HSS is told.
func TestReregisterAndExpire(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		ok := r.registered("c1", ue)
		route := ok.Get("Service-Route")
		r.h.sars()
		re := r.send(r.register("c1", ue, 600, prot))
		if re.StatusCode != 200 || len(r.h.mar) != 1 || re.Get("Service-Route") != route {
			t.Fatalf("reregistration: %d, %d MARs", re.StatusCode, len(r.h.mar))
		}
		// TS 23.228 §5.2.2.4 step 6.
		if q := r.h.sar; len(q) != 1 || q[0].Type != cx.AssignReRegistration || !q[0].HaveData || q[0].HSS != "hss1" ||
			q[0].Private != private || len(q[0].Public) != 1 || q[0].Public[0] != public || q[0].ServerName != settings().Name {
			t.Errorf("reregistration SARs: %+v", q)
		}
		r.h.sars()
		if !strings.Contains(re.Get("Contact"), "expires=600") {
			t.Errorf("Contact: %q", re.Get("Contact"))
		}
		if r.send(r.register("c1", "sip:198.51.100.78:5060", 600, prot)).StatusCode != 403 {
			t.Error("new contact without authentication")
		}
		if r.send(r.register("c1", ue, 30, prot)).StatusCode != 423 {
			t.Error("too short")
		}
		time.Sleep(600 * time.Second)
		synctest.Wait()
		if got := r.h.sars(); len(got) != 1 || got[0] != cx.TimeoutDeregistration {
			t.Errorf("SAR: %v", got)
		}
		if len(r.s.subs) != 0 {
			t.Error("subscriber held after expiry")
		}
	})
}

// The SAR of a reregistration (reassign): off, not answered, refused, and
// another S-CSCF assigned (TS 29.228 §8.1.2). The 200 does not depend on it.
func TestReregisterSAR(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		experimental := func(code uint32) func(cx.AssignRequest) (cx.AssignAnswer, error, bool) {
			return func(q cx.AssignRequest) (cx.AssignAnswer, error, bool) {
				return cx.AssignAnswer{Result: cx.Result{Code: code, Experimental: true}, ServerName: "sip:other.ims.example.net"},
					nil, q.Type == cx.AssignReRegistration
			}
		}
		for name, c := range map[string]struct {
			off    bool
			assign func(cx.AssignRequest) (cx.AssignAnswer, error, bool)
			sars   int
			ends   bool
		}{
			"off": {off: true},
			"not answered": {sars: 1, assign: func(q cx.AssignRequest) (cx.AssignAnswer, error, bool) {
				return cx.AssignAnswer{}, cx.ErrNoAnswer, q.Type == cx.AssignReRegistration
			}},
			"refused":        {sars: 1, assign: experimental(cx.UserUnknown)},
			"another S-CSCF": {sars: 1, assign: experimental(cx.IdentityAlreadyRegistered), ends: true},
		} {
			r := newRig(t)
			r.registeredWatched()
			r.s.cfg().ReregistrationSAR = !c.off
			r.h.assign = c.assign
			r.l.HandleSIP(transport.Source{Network: "udp", Remote: icscf, Local: self}, r.register("c1", ue, 600, prot))
			synctest.Wait()
			var ok bool
			var last string // event of the contact in the last NOTIFY
			zero := 0
			for range 3 { // a NOTIFY or REGISTER may wait for the one before
				r.mu.Lock()
				for _, m := range r.out {
					ok = ok || m.StatusCode == 200
				}
				r.out = nil
				r.mu.Unlock()
				for _, q := range r.requests() {
					if q.m.Method == "NOTIFY" {
						last = doc(t, q.m).find("tel:+15550100").Contacts[0].Event
					} else if q.m.Get("Expires") == "0" {
						zero++
					}
					r.answerAS(q, 200)
				}
				synctest.Wait()
			}
			if !ok {
				t.Errorf("%s: no 200", name)
			}
			// One SAR at most: none clears the other S-CSCF's assignment.
			if got := r.h.sars(); len(got) != c.sars {
				t.Errorf("%s: SARs %v", name, got)
			}
			if c.ends != (len(r.s.subs) == 0) || c.ends != (last == "deactivated") || c.ends != (zero == 1) {
				t.Errorf("%s: %d subscribers, last event %q, %d third-party deregistrations", name, len(r.s.subs), last, zero)
			}
		}
	})
}

// A deregistration that comes first leaves nothing to tell the HSS.
func TestReassignAfterEnd(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		r.registered("c1", ue)
		sub := r.s.subs[private]
		reg := sub.regs[public]
		r.s.Terminate(cx.Termination{Private: private, Reason: cx.PermanentTermination})
		synctest.Wait()
		r.h.sars()
		r.s.reassign(sub, reg)
		if got := r.h.sars(); len(got) != 0 {
			t.Errorf("SARs %v", got)
		}
	})
}

// §5.4.1.4.1 — deregistration lists the contact with expires=0.
func TestDeregister(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		r.registered("c1", ue)
		r.h.sars()
		prot := `Digest username="` + private + `", realm="` + realm + `", uri="sip:` + realm + `", nonce="", response="", integrity-protected="yes"`
		if got := r.send(r.register("c1", "sip:198.51.100.78:5060", 0, prot)); got.StatusCode != 481 {
			t.Errorf("unknown contact: %d", got.StatusCode)
		}
		d := r.send(r.register("c1", ue, 0, prot))
		if d.StatusCode != 200 || !strings.Contains(d.Get("Contact"), "expires=0") {
			t.Fatalf("%s", d.Bytes())
		}
		if got := r.h.sars(); len(got) != 1 || got[0] != cx.UserDeregistration {
			t.Errorf("SAR: %v", got)
		}
		if len(r.s.subs) != 0 {
			t.Error("subscriber held")
		}
	})
}

// §5.4.1.2.2 step 4A — a new initial registration of the same private
// identity from another contact ends the old one (core-fix-list S-CSCF item 2:
// the Kamailio S-CSCF kept both).
func TestRegisterNewContactReplaces(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		r.registered("c1", ue)
		ok := r.registered("c2", "sip:198.51.100.78:5060")
		if cs, _ := ok.List("Contact"); len(cs) != 1 || !strings.Contains(cs[0], "198.51.100.78") {
			t.Errorf("Contact: %q", cs)
		}
		if n := len(r.s.subs[private].regs[public].bindings); n != 1 {
			t.Errorf("%d bindings", n)
		}
		// The same contact again keeps its binding (a re-authentication).
		ok = r.registered("c3", "sip:198.51.100.78:5060")
		if cs, _ := ok.List("Contact"); len(cs) != 1 {
			t.Errorf("Contact: %q", cs)
		}
	})
}

// §5.4.1.1 — only IMS AKA (without IPsec too: TestAKAWithoutIPsec).
func TestRegisterRefused(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		for name, auth := range map[string]string{
			"tls-yes": `Digest username="` + private + `", realm="` + realm + `", uri="sip:x", nonce="", response="", integrity-protected="tls-yes"`,
			"AKAv2":   `Digest username="` + private + `", realm="` + realm + `", uri="sip:x", nonce="", response="", algorithm=AKAv2-SHA-256, integrity-protected="no"`,
		} {
			if got := r.send(r.register("c1", ue, 600, auth)); got.StatusCode != 403 {
				t.Errorf("%s: %d", name, got.StatusCode)
			}
		}
		m := r.register("c1", ue, 600, "x")
		m.Del("Authorization")
		if r.send(m).StatusCode != 403 {
			t.Error("no Authorization")
		}
		r.h.fail = true
		if r.send(r.register("c1", ue, 600, unprotected())).StatusCode != 480 {
			t.Error("MAR unanswered")
		}
	})
}

func TestChooseContacts(t *testing.T) {
	c := func(uri string, q float64) contactReq {
		a, _ := sip.ParseNameAddr("<" + uri + ">")
		return contactReq{addr: a, q: q}
	}
	if got := chooseContacts([]contactReq{c("sip:a@192.0.2.1", 0.5), c("sip:b@192.0.2.2", 0.9)}); len(got) != 1 || got[0].q != 0.9 {
		t.Errorf("different addresses: %+v", got)
	}
	if got := chooseContacts([]contactReq{c("sip:a@192.0.2.1", 0.5), c("sip:b@192.0.2.1", 0.9)}); len(got) != 2 {
		t.Errorf("same address: %+v", got)
	}
}

func TestChargingVector(t *testing.T) {
	for in, want := range map[string]string{
		"icid-value=1;orig-ioi=v;term-ioi=x": "icid-value=1;orig-ioi=v",
		"icid-value=1":                       "icid-value=1",
		"orig-ioi=v":                         "",
		"":                                   "",
	} {
		if got := chargingVector(in, ""); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
	if got := chargingVector("icid-value=1;orig-ioi=v;term-ioi=x", `"Type 1h"`); got != `icid-value=1;orig-ioi=v;term-ioi="Type 1h"` {
		t.Errorf("with term-ioi: %q", got)
	}
}

func TestSettings(t *testing.T) {
	if err := settings().Validate(); err != nil {
		t.Fatal(err)
	}
	for name, f := range map[string]func(*Settings){
		"user in name":     func(s *Settings) { s.Name = "sip:x@scscf" },
		"no realm":         func(s *Settings) { s.Realm = "" },
		"no AS wait":       func(s *Settings) { s.ASWait = 0 },
		"AS wait too long": func(s *Settings) { s.ASWait = 64 * s.Timers.T1 },
		"no restoration":   func(s *Settings) { s.Restoration.Method = "" },
		"hss no timeout":   func(s *Settings) { s.Restoration = Restoration{Method: RestoreHSS} },
		"pcrf no P-CSCF":   func(s *Settings) { s.Restoration = Restoration{Method: RestorePCRF, Alternative: "x"} },
		"max below min":    func(s *Settings) { s.MaxExpires = s.MinExpires - time.Second },
		"default too long": func(s *Settings) { s.DefaultExpires = s.MaxExpires + time.Second },
		"fraction":         func(s *Settings) { s.MinExpires += time.Millisecond },
		"no AKA version":   func(s *Settings) { s.AKAVersion = "" },
		"no auth wait":     func(s *Settings) { s.AuthWait = 0 },
	} {
		s := settings()
		f(&s)
		if s.Validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// Users lists each registered public identity with its contact and Path.
func TestUsers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		if len(r.s.Users()) != 0 {
			t.Fatal("users before any registration")
		}
		r.registered("c1", ue)
		u := r.s.Users()
		if len(u) == 0 {
			t.Fatal("no users")
		}
		if u[0].Private != private || len(u[0].Contacts) != 1 || u[0].Contacts[0].PCSCF != "sip:term@pcscf.ims.example.net;lr" ||
			len(u[0].Associated) == 0 || u[0].Contacts[0].Expires.IsZero() {
			t.Errorf("users: %+v", u)
		}
	})
}
