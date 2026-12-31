package pcscf

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"vectorcore-ims/internal/n5"
	"vectorcore-ims/internal/rx"
	"vectorcore-ims/internal/sbi"
	"vectorcore-ims/internal/sip"
)

// pcf is a PCF that answers in process (the call tests run with a fake clock,
// which real sockets do not follow). The HTTP/2 path itself is tested in
// internal/sbi and internal/n5.
type pcf struct {
	mu     sync.Mutex
	got    []pcfRequest
	status int    // answer to a create or update; 0: 201 or 200
	cause  string // problem cause with an error status
	next   int
	c      *n5.Client
	early  string // termination cause sent before a create is answered
}

type pcfRequest struct {
	method, target string
	body           map[string]any
}

func (f *pcf) Do(ctx context.Context, r sbi.Request) (*sbi.Response, error) {
	var body map[string]any
	_ = json.Unmarshal(r.Body, &body)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.got = append(f.got, pcfRequest{r.Method, r.Target, body})
	if asc, ok := body["ascReqData"].(map[string]any); ok && f.early != "" {
		path := strings.TrimPrefix(asc["notifUri"].(string), "http://192.0.2.50:7778")
		f.c.Handler().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("POST", path+"/terminate", strings.NewReader(`{"termCause":"`+f.early+`","resUri":"x"}`)))
	}
	h := http.Header{}
	switch {
	case strings.HasSuffix(r.Target, "/delete"):
		return &sbi.Response{Status: 204, Header: h}, nil
	case f.status != 0:
		h.Set("Content-Type", "application/problem+json")
		b, _ := json.Marshal(sbi.Problem{Status: f.status, Cause: f.cause})
		return &sbi.Response{Status: f.status, Header: h, Body: b}, nil
	case r.Method == "POST":
		f.next++
		h.Set("Location", "http://pcf.test/npcf-policyauthorization/v1/app-sessions/"+strconv.Itoa(f.next))
		return &sbi.Response{Status: 201, Header: h, Body: []byte(`{"ascRespData":{"suppFeat":"10"}}`)}, nil
	}
	return &sbi.Response{Status: 200, Header: h, Body: []byte(`{}`)}, nil
}

// methods lists the requests as "POST", "PATCH" and "DELETE" (the delete
// operation).
func (f *pcf) methods() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, g := range f.got {
		m := g.method
		if strings.HasSuffix(g.target, "/delete") {
			m = "DELETE"
		}
		out = append(out, m)
	}
	return strings.Join(out, " ")
}

func (f *pcf) expect(t *testing.T, want string) {
	t.Helper()
	synctest.Wait()
	if got := f.methods(); got != want {
		t.Errorf("PCF got %q, want %q", got, want)
	}
}

func (f *pcf) request(i int) pcfRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.got[i]
}

// terminate sends the PCF's termination request for the i-th created session
// (TS 29.514 §4.2.5.3).
func (f *pcf) terminate(t *testing.T, i int, cause string) {
	t.Helper()
	asc := f.request(i).body["ascReqData"].(map[string]any)
	path := strings.TrimPrefix(asc["notifUri"].(string), "http://192.0.2.50:7778")
	w := httptest.NewRecorder()
	f.c.Handler().ServeHTTP(w, httptest.NewRequest("POST", path+"/terminate", strings.NewReader(`{"termCause":"`+cause+`","resUri":"x"}`)))
	if w.Code != 204 {
		t.Fatalf("terminate: %d", w.Code)
	}
}

// n5Rig registers the phone over NR (pani) with N5, and Rx too when withRx.
func n5Rig(t *testing.T, change func(*Settings), pani string, withRx bool) (*rig, *pcf, *pcrf) {
	r := newRig(t, func(s *Settings) {
		s.RxNoAnswer, s.N5NoAnswer, s.N5ReleaseWait, s.RxReleaseWait = rxContinue, rxContinue, time.Second, time.Second
		if change != nil {
			change(s)
		}
	})
	r.pani = pani
	f := &pcf{}
	c, err := n5.New(n5.Config{PCF: "http://pcf.test", DNN: "ims", NotifyBase: "http://192.0.2.50:7778/n5", AnswerTimeout: 3 * time.Second}, f, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	f.c = c
	if err := r.p.UseN5(c); err != nil {
		t.Fatal(err)
	}
	var p *pcrf
	if withRx {
		p = &pcrf{code: 2001}
		rc, err := newRxClient(p)
		if err != nil {
			t.Fatal(err)
		}
		if err := r.p.UseRx(rc); err != nil {
			t.Fatal(err)
		}
	}
	r.register()
	return r, f, p
}

func newRxClient(p *pcrf) (*rx.Client, error) {
	c, err := rx.New(rx.Config{LocalFQDN: "pcscf", LocalRealm: "ims", DestinationRealm: "epc", AnswerTimeout: 3 * time.Second}, slog.New(slog.DiscardHandler))
	if err != nil {
		return nil, err
	}
	p.c = c
	c.Attach(p)
	return c, nil
}

const nrPANI = "3GPP-NR-FDD;utran-cell-id-3gpp=0010100010019B01000000001"

func TestOnNR(t *testing.T) {
	for v, want := range map[string]bool{nrPANI: true, "3gpp-nr-tdd": true, "3GPP-E-UTRAN-FDD;utran-cell-id-3gpp=1": false, "IEEE-802.11": false, "": false} {
		m := request("REGISTER", "192.0.2.1:5060")
		if v != "" {
			m.Set("P-Access-Network-Info", v)
		}
		if onNR(m) != want {
			t.Errorf("%q: got %v", v, !want)
		}
	}
}

// A phone on NR with Rx and N5 both on: its call goes over N5, not Rx.
// pcap: testdata/pcaps/volte-iphone-mo-remote-bye.pcap frames 1-33 (SIP as
// captured on LTE; P-Access-Network-Info of the REGISTER changed to NR)
func TestN5OutgoingCall(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, f, p := n5Rig(t, nil, nrPANI, true)
		f.expect(t, "")
		inv := outgoing(r)
		ring := withSDP(answer(inv, 183, "Contact", "<sip:198.18.25.105:5060>", "Feature-Caps", `*;+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel"`), farSDP)
		r.to(r.in(sAddr, "tcp", ring), phone)
		f.expect(t, "POST")
		out := r.to(r.in(sAddr, "tcp", okFor(inv)), phone)
		f.expect(t, "POST") // unchanged: not sent again
		p.expect(t, 0, 0)

		asc := f.request(0).body["ascReqData"].(map[string]any)
		if asc["ueIpv4"] != phone.Addr().String() || asc["dnn"] != "ims" || asc["afAppId"] != "urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel" {
			t.Errorf("ascReqData %v", asc)
		}
		mc := asc["medComponents"].(map[string]any)["1"].(map[string]any)
		if mc["medType"] != "AUDIO" || mc["fStatus"] != "ENABLED" || mc["marBwUl"] != "41000 bps" {
			t.Errorf("component %v", mc)
		}
		subs := mc["medSubComps"].(map[string]any)
		rtp, rtcp := subs["1"].(map[string]any), subs["2"].(map[string]any)
		// The same filters as for Rx (TS 29.513 table 7.2.3-1).
		if d := rtp["fDescs"].([]any); d[0] != "permit in 17 from 198.18.3.50 to 198.18.25.105 11760" || d[1] != "permit out 17 from 198.18.25.105 to 198.18.3.50 49120" {
			t.Errorf("RTP %v", d)
		}
		if rtcp["flowUsage"] != "RTCP" {
			t.Errorf("RTCP %v", rtcp)
		}

		msgs, _, _ := load(t, "volte-iphone-mo-remote-bye.pcap")
		bye := msgs[29].Clone()
		rr, _ := uris(out, "Record-Route")
		bye.SetList("Route", bracket(rr[len(rr)-1:]))
		bye.Set("From", out.Get("To"))
		b := r.to(r.in(sAddr, "udp", bye), phone)
		r.in(phone, "udp", sip.NewResponse(b, 200, "x"))
		f.expect(t, "POST DELETE")
		if f.request(1).target != "http://pcf.test/npcf-policyauthorization/v1/app-sessions/1/delete" || f.c.Open() != 0 {
			t.Error("not deleted")
		}
	})
}

// The same phone on LTE uses Rx.
func TestN5NotForLTE(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, f, p := n5Rig(t, nil, "3GPP-E-UTRAN-FDD;utran-cell-id-3gpp=0010100010019B01", true)
		inv := outgoing(r)
		r.to(r.in(sAddr, "tcp", okFor(inv)), phone)
		p.expect(t, 1, 0)
		f.expect(t, "")
	})
}

// With only N5 on, every phone uses it, whatever its access.
func TestN5Only(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, f, _ := n5Rig(t, nil, "", false)
		inv := outgoing(r)
		r.to(r.in(sAddr, "tcp", okFor(inv)), phone)
		f.expect(t, "POST")
	})
}

// A refusal, or failed session binding, is a 500 to the caller (TS 24.229
// §5.2.7.2); no answer follows n5.no_answer.
func TestN5Refused(t *testing.T) {
	for _, c := range []struct {
		status   int
		cause    string
		noAnswer string
		want     int
	}{
		{403, "REQUESTED_SERVICE_NOT_AUTHORIZED", rxContinue, 500},
		{500, "PDU_SESSION_NOT_AVAILABLE", rxContinue, 500},
		{503, "", rxContinue, 200},
		{503, "", rxReject, 500},
	} {
		synctest.Test(t, func(t *testing.T) {
			r, f, _ := n5Rig(t, func(s *Settings) { s.N5NoAnswer = c.noAnswer }, nrPANI, true)
			inv := outgoing(r)
			f.mu.Lock()
			f.status, f.cause = c.status, c.cause
			f.mu.Unlock()
			if got := r.to(r.in(sAddr, "tcp", okFor(inv)), phone).StatusCode; got != c.want {
				t.Errorf("%d %s %s: %d to the phone, want %d", c.status, c.cause, c.noAnswer, got, c.want)
			}
		})
	}
}

// The PDU session ends before the PCF has answered the create (TS 29.514
// §4.2.5.3): the call is refused and not kept, whatever n5.no_answer says.
func TestN5TerminatedBeforeAnswer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, f, _ := n5Rig(t, nil, nrPANI, true)
		inv := outgoing(r)
		f.mu.Lock()
		f.early = "PDU_SESSION_TERMINATION"
		f.mu.Unlock()
		if got := r.to(r.in(sAddr, "tcp", okFor(inv)), phone).StatusCode; got != 500 {
			t.Errorf("%d to the phone, want 500", got)
		}
		synctest.Wait()
		f.expect(t, "POST DELETE")
		if n := f.c.Open(); n != 0 {
			t.Errorf("%d sessions left", n)
		}
	})
}

// The PCF ends the call's session (TS 29.514 §4.2.5.3): the call is released
// after n5.release_wait (TS 24.229 §5.2.8.1.2).
func TestN5TerminatedCall(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, f, _ := n5Rig(t, nil, nrPANI, false)
		inv := outgoing(r)
		r.to(r.in(sAddr, "tcp", okFor(inv)), phone)
		f.expect(t, "POST")
		r.take()
		f.terminate(t, 0, "ALL_SDF_DEACTIVATION")
		f.expect(t, "POST DELETE")
		synctest.Wait()
		if out := callOnly(r.take()); len(out) != 0 {
			t.Fatalf("released before n5.release_wait: %d messages", len(out))
		}
		time.Sleep(1100 * time.Millisecond)
		synctest.Wait()
		out := callOnly(r.take())
		if len(out) == 0 || out[0].m.Method != "BYE" || out[0].d.Addr != sAddr || out[0].m.Get("Reason") != "SIP;cause=503" {
			t.Fatalf("call not released, %d messages", len(out))
		}
	})
}

// n5.registration: the signalling flows go to the PCF (TS 29.514 §4.2.2.16);
// the end of the PDU session ends the phone's calls and refuses new ones
// until it registers again (TS 24.229 §5.2.6.4.3).
func TestN5Signalling(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, f, p := n5Rig(t, func(s *Settings) { s.N5Registration, s.RxRegistration = true, true }, nrPANI, true)
		f.expect(t, "POST")
		p.expect(t, 0, 0)
		asc := f.request(0).body["ascReqData"].(map[string]any)
		if asc["suppFeat"] != "8000050" {
			t.Errorf("suppFeat %v", asc["suppFeat"])
		}
		sub := asc["medComponents"].(map[string]any)["0"].(map[string]any)["medSubComps"].(map[string]any)["1"].(map[string]any)
		want := "permit in ip from " + phone.Addr().String() + " to " + self.Addr().String()
		if sub["flowUsage"] != "AF_SIGNALLING" || sub["afSigProtocol"] != "SIP" || sub["fStatus"] != "ENABLED" || sub["fDescs"].([]any)[0] != want {
			t.Errorf("signalling %v", sub)
		}
		inv := outgoing(r)
		r.to(r.in(sAddr, "tcp", okFor(inv)), phone)
		f.expect(t, "POST POST")
		f.terminate(t, 0, "PDU_SESSION_TERMINATION")
		synctest.Wait()
		f.expect(t, "POST POST DELETE DELETE")
		if r.p.store.source(at(phone)).lost != true {
			t.Error("signalling path not marked lost")
		}
		out := callOnly(r.take())
		if len(out) == 0 || out[0].m.Method != "BYE" || out[0].d.Addr != sAddr {
			t.Fatalf("call not released, %d messages", len(out))
		}
		// A call to the phone is refused until it registers again.
		if c := r.to(r.in(sAddr, "udp", request("INVITE", sAddr.String(), "Route", r.path())), sAddr).StatusCode; c != 500 {
			t.Errorf("new call: %d, want 500", c)
		}
		// Deregistration (end of the registration) with no session left: nothing more.
		r.p.store.end(r.p.store.source(at(phone)), "test")
		f.expect(t, "POST POST DELETE DELETE")
	})
}
