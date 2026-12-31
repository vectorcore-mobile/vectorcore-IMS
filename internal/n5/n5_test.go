package n5

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"vectorcore-ims/internal/sbi"
)

// fakePCF records requests and answers with the next queued answer, or with
// 201/204/200 by method.
type fakePCF struct {
	mu      sync.Mutex
	got     []seen
	answers []answer
}

type seen struct {
	method, path, ctype string
	body                map[string]any
}

type answer struct {
	status int
	body   string
	delay  time.Duration
}

func (f *fakePCF) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	f.mu.Lock()
	f.got = append(f.got, seen{r.Method, r.URL.Path, r.Header.Get("Content-Type"), m})
	var a *answer
	if len(f.answers) > 0 {
		a = &f.answers[0]
		f.answers = f.answers[1:]
	}
	f.mu.Unlock()
	if a != nil {
		time.Sleep(a.delay)
		if a.body != "" {
			w.Header().Set("Content-Type", "application/problem+json")
		}
		w.WriteHeader(a.status)
		io.WriteString(w, a.body)
		return
	}
	switch {
	case r.Method == "POST" && r.URL.Path == collection:
		w.Header().Set("Location", "http://"+r.Host+collection+"/1")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(201)
		io.WriteString(w, `{"ascReqData":{},"ascRespData":{"suppFeat":"10"}}`)
	case strings.HasSuffix(r.URL.Path, "/delete"):
		w.WriteHeader(204)
	default:
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{}`)
	}
}

func (f *fakePCF) requests() []seen {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]seen{}, f.got...)
}

func (f *fakePCF) queue(a ...answer) {
	f.mu.Lock()
	f.answers = append(f.answers, a...)
	f.mu.Unlock()
}

func h2c(t *testing.T, h http.Handler) *httptest.Server {
	s := httptest.NewUnstartedServer(h)
	var p http.Protocols
	p.SetUnencryptedHTTP2(true)
	s.Config.Protocols = &p
	s.Start()
	t.Cleanup(s.Close)
	return s
}

func setup(t *testing.T, retryFor time.Duration) (*Client, *fakePCF, *httptest.Server) {
	f := &fakePCF{}
	pcf := h2c(t, f)
	sc, err := sbi.New(sbi.Config{NFType: "PCSCF", Name: "test", Timeout: time.Second, MaxBody: 1 << 16})
	if err != nil {
		t.Fatal(err)
	}
	c, err := New(Config{PCF: pcf.URL, DNN: "ims", NotifyBase: "http://192.0.2.50:7778/n5", AnswerTimeout: 300 * time.Millisecond,
		RetryInterval: 20 * time.Millisecond, RetryFor: retryFor}, sc, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	return c, f, pcf
}

func u64(v uint64) *uint64 { return &v }

var ue = netip.MustParseAddr("10.0.0.5")

func audio(port string) Media {
	return Media{Number: 1, Type: "AUDIO", Status: "ENABLED", MaxUL: u64(41000), MaxDL: u64(41000), Codecs: []string{"uplink offer", "downlink answer"},
		Flows: []Flow{
			{Number: 1, Descriptions: []string{"permit in 17 from 10.0.0.5 to 192.0.2.60 " + port, "permit out 17 from 192.0.2.60 to 10.0.0.5 50000"}},
			{Number: 2, Usage: "RTCP", Descriptions: []string{"permit in 17 from 10.0.0.5 to 192.0.2.60 30001", "permit out 17 from 192.0.2.60 to 10.0.0.5 50001"}},
		}}
}

func TestFeatures(t *testing.T) {
	if s := features(FeatIMSSBI); s != "10" {
		t.Fatal(s)
	}
	if s := features(FeatIMSSBI, FeatProvAFsignalFlow); s != "50" {
		t.Fatal(s)
	}
	if !hasFeature("10", 5) || hasFeature("10", 1) || hasFeature("2", 5) || !hasFeature("2", 2) || hasFeature("", 5) || hasFeature("zz", 1) {
		t.Fatal("hasFeature")
	}
}

func TestCreateUpdateDelete(t *testing.T) {
	c, f, _ := setup(t, 0)
	s := c.NewSession(nil)
	r := Request{UE: ue, AppID: "urn:urn-7:3gpp-service.ims.icsi.mmtel", Media: []Media{audio("30000")}}
	if err := s.Authorize(r); err != nil {
		t.Fatal(err)
	}
	got := f.requests()
	if len(got) != 1 || got[0].method != "POST" || got[0].path != collection || got[0].ctype != "application/json" {
		t.Fatalf("%+v", got)
	}
	asc := got[0].body["ascReqData"].(map[string]any)
	if asc["ueIpv4"] != "10.0.0.5" || asc["dnn"] != "ims" || asc["suppFeat"] != "8000010" || asc["afAppId"] != r.AppID ||
		!strings.HasPrefix(asc["notifUri"].(string), "http://192.0.2.50:7778/n5/") {
		t.Fatalf("ascReqData %v", asc)
	}
	mc := asc["medComponents"].(map[string]any)["1"].(map[string]any)
	if mc["medCompN"] != 1.0 || mc["medType"] != "AUDIO" || mc["marBwUl"] != "41000 bps" || mc["fStatus"] != "ENABLED" {
		t.Fatalf("component %v", mc)
	}
	if _, ok := mc["rrBw"]; ok {
		t.Fatal("null attribute in the create")
	}
	sub := mc["medSubComps"].(map[string]any)["2"].(map[string]any)
	if sub["fNum"] != 2.0 || sub["flowUsage"] != "RTCP" || len(sub["fDescs"].([]any)) != 2 {
		t.Fatalf("sub-component %v", sub)
	}
	if c.Open() != 1 {
		t.Fatal("not open")
	}

	// The same again: nothing is sent.
	if err := s.Authorize(r); err != nil || len(f.requests()) != 1 {
		t.Fatalf("unchanged sent again: %v", err)
	}

	// The RTP port changes, the RTCP flow goes, a video component is added.
	m := audio("30002")
	m.Flows = m.Flows[:1]
	video := Media{Number: 2, Type: "VIDEO", Status: "ENABLED", Flows: []Flow{{Number: 1, Descriptions: []string{"permit in 17 from 10.0.0.5 to 192.0.2.60 30010"}}}}
	if err := s.Authorize(Request{UE: ue, Media: []Media{m, video}, Several: true}); err != nil {
		t.Fatal(err)
	}
	p := f.requests()[1]
	if p.method != "PATCH" || p.path != collection+"/1" || p.ctype != "application/merge-patch+json" {
		t.Fatalf("%+v", p)
	}
	pasc := p.body["ascReqData"].(map[string]any)
	pc := pasc["medComponents"].(map[string]any)
	subs := pc["1"].(map[string]any)["medSubComps"].(map[string]any)
	if v, ok := subs["2"]; !ok || v != nil {
		t.Fatalf("RTCP flow not removed: %v", subs)
	}
	if v, ok := pc["1"].(map[string]any)["rrBw"]; !ok || v != nil {
		t.Fatal("unset attribute not null in the patch")
	}
	if pc["2"] == nil {
		t.Fatal("video missing")
	}
	// IMS_SBI came back in suppFeat: sipForkInd may be sent.
	if pasc["sipForkInd"] != "SEVERAL_DIALOGUES" {
		t.Fatalf("sipForkInd %v", pasc["sipForkInd"])
	}

	// Only the audio again: video becomes null.
	if err := s.Authorize(Request{UE: ue, Media: []Media{m}}); err != nil {
		t.Fatal(err)
	}
	pc = f.requests()[2].body["ascReqData"].(map[string]any)["medComponents"].(map[string]any)
	if v, ok := pc["2"]; !ok || v != nil || len(pc) != 1 {
		t.Fatalf("video not removed: %v", pc)
	}
	if f.requests()[2].body["ascReqData"].(map[string]any)["sipForkInd"] != "SINGLE_DIALOGUE" {
		t.Fatal("SINGLE_DIALOGUE not sent")
	}

	s.End()
	s.End()
	c.Wait(context.Background())
	last := f.requests()[3]
	if last.method != "POST" || last.path != collection+"/1/delete" || len(f.requests()) != 4 {
		t.Fatalf("delete: %+v", f.requests())
	}
	if c.Open() != 0 {
		t.Fatal("still open")
	}
	if err := s.Authorize(r); err != ErrEnded {
		t.Fatal(err)
	}
}

func TestNoForkWithoutIMSSBI(t *testing.T) {
	c, f, _ := setup(t, 0)
	f.queue(answer{status: 201})
	s := c.NewSession(nil)
	// The queued 201 has no Location: no resource.
	if err := s.Authorize(Request{UE: ue, Media: []Media{audio("1")}}); err != ErrNoAnswer {
		t.Fatalf("201 without Location: %v", err)
	}
	// The next try creates again.
	if err := s.Authorize(Request{UE: ue, Media: []Media{audio("1")}}); err != nil {
		t.Fatal(err)
	}
	if len(f.requests()) != 2 || f.requests()[1].method != "POST" {
		t.Fatal("not created again")
	}
	s.feats = "" // a PCF without IMS_SBI
	if err := s.Authorize(Request{UE: ue, Media: []Media{audio("1")}, Several: true}); err != nil {
		t.Fatal(err)
	}
	if len(f.requests()) != 2 {
		t.Fatal("sipForkInd sent without IMS_SBI")
	}
}

func TestOutcomes(t *testing.T) {
	c, f, _ := setup(t, 0)
	for _, x := range []struct {
		a    answer
		want string
	}{
		{answer{status: 403, body: `{"cause":"REQUESTED_SERVICE_NOT_AUTHORIZED"}`}, "refused 403 REQUESTED_SERVICE_NOT_AUTHORIZED"},
		{answer{status: 500, body: `{"cause":"PDU_SESSION_NOT_AVAILABLE"}`}, "refused 500 PDU_SESSION_NOT_AVAILABLE"},
		{answer{status: 500, body: `{"cause":"SYSTEM_FAILURE"}`}, "none"},
		{answer{status: 503}, "none"},
		{answer{status: 504, body: `{"cause":"TARGET_NF_NOT_REACHABLE"}`}, "none"}, // from an SCP
		{answer{status: 201, delay: 500 * time.Millisecond}, "none"},               // too late
	} {
		f.queue(x.a)
		err := c.NewSession(nil).Authorize(Request{UE: ue, Media: []Media{audio("1")}})
		got := "none"
		if no, ok := err.(*Refused); ok {
			got = "refused " + itoa(no.Status) + " " + no.Cause
		} else if err != ErrNoAnswer {
			t.Fatalf("%+v: %v", x.a, err)
		}
		if got != x.want {
			t.Errorf("%+v: got %s, want %s", x.a, got, x.want)
		}
	}
	if c.Refused.Load() != 2 || c.NoAnswer.Load() != 4 || c.Open() != 0 {
		t.Fatalf("refused %d no answer %d open %d", c.Refused.Load(), c.NoAnswer.Load(), c.Open())
	}
}

func itoa(n int) string { return strconv.Itoa(n) }

func TestDeleteRetry(t *testing.T) {
	c, f, _ := setup(t, time.Second)
	s := c.NewSession(nil)
	if err := s.Authorize(Request{UE: ue, Media: []Media{audio("1")}}); err != nil {
		t.Fatal(err)
	}
	f.queue(answer{status: 503}, answer{status: 503})
	s.End()
	c.Wait(context.Background())
	if n := len(f.requests()); n != 4 || c.DeleteFailed.Load() != 0 {
		t.Fatalf("%d requests, %d failed", n, c.DeleteFailed.Load())
	}
	// 404: gone already, no retry.
	s = c.NewSession(nil)
	_ = s.Authorize(Request{UE: ue, Media: []Media{audio("1")}})
	f.queue(answer{status: 404})
	s.End()
	c.Wait(context.Background())
	if n := len(f.requests()); n != 6 || c.DeleteFailed.Load() != 0 {
		t.Fatalf("%d requests, %d failed", n, c.DeleteFailed.Load())
	}
}

func TestTerminate(t *testing.T) {
	c, f, _ := setup(t, 0)
	causes := make(chan string, 1)
	s := c.NewSession(func(cause string) { causes <- cause })
	if err := s.Authorize(Request{UE: ue, Signalling: true, Media: []Media{{Number: 0, Flows: []Flow{{Number: 1, Usage: "AF_SIGNALLING", Status: "ENABLED", SigProtocol: "SIP"}}}}}); err != nil {
		t.Fatal(err)
	}
	if asc := f.requests()[0].body["ascReqData"].(map[string]any); asc["suppFeat"] != "8000050" {
		t.Fatalf("suppFeat %v", asc["suppFeat"])
	}
	h := c.Handler()
	call := func(path, body string) int {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("POST", path, bytes.NewBufferString(body)))
		return w.Code
	}
	if code := call("/n5/unknown/terminate", `{"termCause":"PDU_SESSION_TERMINATION","resUri":"x"}`); code != 404 {
		t.Fatalf("unknown session: %d", code)
	}
	if code := call("/n5/"+s.name+"/notify", `{}`); code != 404 {
		t.Fatalf("notify: %d", code)
	}
	if code := call("/n5/"+s.name+"/terminate", `{"resUri":"x"}`); code != 400 {
		t.Fatalf("no cause: %d", code)
	}
	if code := call("/n5/"+s.name+"/terminate", `{"termCause":"PDU_SESSION_TERMINATION","resUri":"x"}`); code != 204 {
		t.Fatalf("terminate: %d", code)
	}
	select {
	case cause := <-causes:
		if cause != "PDU_SESSION_TERMINATION" {
			t.Fatal(cause)
		}
	case <-time.After(time.Second):
		t.Fatal("not told")
	}
	c.Wait(context.Background())
	// §4.2.5.3 — the delete follows.
	if last := f.requests()[len(f.requests())-1]; last.path != collection+"/1/delete" {
		t.Fatalf("%+v", last)
	}
	if c.Terminations.Load() != 1 || c.Open() != 0 {
		t.Fatal("counters")
	}
}

// The callback server over HTTP/2, as the PCF would reach it.
// The PCF asks for the end of a session before it has answered the create (the
// PDU session ended while it waited for the SMF).
func TestTerminateBeforeAnswer(t *testing.T) {
	for name, a := range map[string]struct {
		answers []answer
		deleted bool
	}{
		"then 201":       {nil, true},
		"then 500":       {[]answer{{status: 500, body: `{"cause":"PDU_SESSION_NOT_AVAILABLE"}`}}, false},
		"then no answer": {[]answer{{status: 201, delay: 500 * time.Millisecond}}, false},
	} {
		t.Run(name, func(t *testing.T) {
			f := &fakePCF{}
			f.queue(a.answers...)
			var c *Client
			codes := make(chan int, 1)
			pcf := h2c(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == collection {
					b, _ := io.ReadAll(r.Body)
					var body struct {
						AscReqData struct {
							NotifURI string `json:"notifUri"`
						} `json:"ascReqData"`
					}
					_ = json.Unmarshal(b, &body)
					rec := httptest.NewRecorder()
					c.Handler().ServeHTTP(rec, httptest.NewRequest("POST", body.AscReqData.NotifURI+"/terminate", strings.NewReader(`{"termCause":"PDU_SESSION_TERMINATION","resUri":"x"}`)))
					codes <- rec.Code
					r.Body = io.NopCloser(bytes.NewReader(b))
				}
				f.ServeHTTP(w, r)
			}))
			sc, err := sbi.New(sbi.Config{NFType: "PCSCF", Name: "test", Timeout: time.Second, MaxBody: 1 << 16})
			if err != nil {
				t.Fatal(err)
			}
			c, err = New(Config{PCF: pcf.URL, NotifyBase: "http://192.0.2.50:7778/n5", AnswerTimeout: 300 * time.Millisecond}, sc, slog.New(slog.DiscardHandler))
			if err != nil {
				t.Fatal(err)
			}
			s := c.NewSession(func(string) { t.Error("told a second time") })
			err = s.Authorize(Request{UE: ue, Media: []Media{audio("30000")}})
			var no *Refused
			if !errors.As(err, &no) || no.Cause != "PDU_SESSION_TERMINATION" {
				t.Errorf("Authorize: %v", err)
			}
			if code := <-codes; code != 204 {
				t.Errorf("terminate: %d", code)
			}
			c.Wait(context.Background())
			if c.Open() != 0 {
				t.Errorf("%d sessions left", c.Open())
			}
			if got := f.requests(); (len(got) == 2 && got[1].path == collection+"/1/delete") != a.deleted {
				t.Errorf("requests %+v", got)
			}
		})
	}
}

// A session whose create failed is not kept.
func TestFailedCreateNotKept(t *testing.T) {
	c, f, _ := setup(t, 0)
	f.queue(answer{status: 503})
	if err := c.NewSession(nil).Authorize(Request{UE: ue, Media: []Media{audio("30000")}}); err != ErrNoAnswer {
		t.Fatal(err)
	}
	if c.Open() != 0 {
		t.Errorf("%d sessions left", c.Open())
	}
}

func TestTerminateOverHTTP2(t *testing.T) {
	c, _, _ := setup(t, 0)
	srv := h2c(t, c.Handler())
	sc, _ := sbi.New(sbi.Config{NFType: "PCF", Name: "t", Timeout: time.Second, MaxBody: 1024})
	resp, err := sc.Do(context.Background(), sbi.Request{Method: "POST", Target: srv.URL + "/n5/none/terminate", ContentType: "application/json", Body: []byte(`{"termCause":"PDU_SESSION_TERMINATION"}`)})
	if err != nil || resp.Status != 404 {
		t.Fatalf("%v %v", resp, err)
	}
}

func FuzzTerminate(f *testing.F) {
	f.Add("/n5/x/terminate", []byte(`{"termCause":"ALL_SDF_DEACTIVATION","resUri":"u"}`))
	f.Add("/n5//terminate", []byte(`{`))
	sc, _ := sbi.New(sbi.Config{NFType: "PCSCF", Name: "f", Timeout: time.Second, MaxBody: 1024})
	c, _ := New(Config{NotifyBase: "http://192.0.2.1:1/n5", AnswerTimeout: time.Second}, sc, slog.New(slog.NewTextHandler(io.Discard, nil)))
	h := c.Handler()
	f.Fuzz(func(t *testing.T, path string, body []byte) {
		if !strings.HasPrefix(path, "/") {
			return
		}
		r, err := http.NewRequest("POST", "http://x"+path, bytes.NewReader(body))
		if err != nil {
			return
		}
		h.ServeHTTP(httptest.NewRecorder(), r)
	})
}

func FuzzFeatures(f *testing.F) {
	f.Add("50", 7)
	f.Fuzz(func(t *testing.T, s string, n int) { hasFeature(s, n) })
}

// TestInterop runs against a real PCF when N5_INTEROP_PCF names its apiRoot,
// e.g. the VectorCore HSS's PCF on loopback with its n5sim tool playing the
// SMF for N5_INTEROP_UE. N5_INTEROP_LISTEN is where the PCF reaches us
// (host:port on loopback). For an https PCF, N5_INTEROP_CA names its CA, and
// N5_INTEROP_CERT and N5_INTEROP_KEY our client certificate. With
// N5_INTEROP_NOTIFY_HOST, our name in that certificate, the callbacks use TLS
// too. Not run otherwise.
func TestInterop(t *testing.T) {
	root, ueAddr, listen := os.Getenv("N5_INTEROP_PCF"), os.Getenv("N5_INTEROP_UE"), os.Getenv("N5_INTEROP_LISTEN")
	if root == "" || ueAddr == "" || listen == "" {
		t.Skip("N5_INTEROP_PCF, N5_INTEROP_UE and N5_INTEROP_LISTEN not set")
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	base, host := "http://"+listen, os.Getenv("N5_INTEROP_NOTIFY_HOST")
	if host != "" {
		_, port, _ := net.SplitHostPort(listen)
		base = "https://" + net.JoinHostPort(host, port)
	}
	sc, err := sbi.New(sbi.Config{NFType: "PCSCF", Name: "interop", Timeout: 3 * time.Second, MaxBody: 1 << 20,
		CAFile: os.Getenv("N5_INTEROP_CA"), CertFile: os.Getenv("N5_INTEROP_CERT"), KeyFile: os.Getenv("N5_INTEROP_KEY")})
	if err != nil {
		t.Fatal(err)
	}
	c, err := New(Config{PCF: root, DNN: "ims", NotifyBase: base + "/n5", AnswerTimeout: 3 * time.Second,
		RetryInterval: time.Second, RetryFor: 5 * time.Second}, sc, log)
	if err != nil {
		t.Fatal(err)
	}
	h := c.Handler()
	var tc *tls.Config
	if host != "" {
		if tc, err = sbi.ServerTLS(os.Getenv("N5_INTEROP_CERT"), os.Getenv("N5_INTEROP_KEY"), os.Getenv("N5_INTEROP_CA"), host); err != nil {
			t.Fatal(err)
		}
		h = sbi.RequireNFType(h, log, "PCF")
	}
	srv, err := sbi.Serve(listen, h, tc, 3*time.Second, log)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	ue := netip.MustParseAddr(ueAddr)
	pcscf := netip.MustParseAddr("127.0.0.1")

	terminated := make(chan string, 2)
	sig := c.NewSession(func(cause string) { terminated <- cause })
	q := Request{UE: ue, Signalling: true, Media: []Media{{Number: 0, Flows: []Flow{{Number: 1, Usage: "AF_SIGNALLING", Status: "ENABLED", SigProtocol: "SIP",
		Descriptions: []string{"permit in ip from " + ue.String() + " to " + pcscf.String(), "permit out ip from " + pcscf.String() + " to " + ue.String()}}}}}}
	if err := sig.Authorize(q); err != nil {
		t.Fatalf("signalling: %v", err)
	}
	t.Logf("signalling session %s, features %q", sig.resource, sig.feats)

	call := c.NewSession(nil)
	m := Media{Number: 1, Type: "AUDIO", Status: "ENABLED", MaxUL: u64(41000), MaxDL: u64(41000), Flows: []Flow{
		{Number: 1, Descriptions: []string{"permit in 17 from " + ue.String() + " to 198.18.25.105 11760", "permit out 17 from 198.18.25.105 to " + ue.String() + " 49120"}},
		{Number: 2, Usage: "RTCP", Descriptions: []string{"permit in 17 from " + ue.String() + " to 198.18.25.105 11761", "permit out 17 from 198.18.25.105 to " + ue.String() + " 49121"}}}}
	r := Request{UE: ue, AppID: "urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel", Media: []Media{m}}
	if err := call.Authorize(r); err != nil {
		t.Fatalf("call: %v", err)
	}
	t.Logf("call session %s, features %q", call.resource, call.feats)
	m.Flows[0].Descriptions[0] = "permit in 17 from " + ue.String() + " to 198.18.25.105 11762"
	m.Flows = m.Flows[:1]
	if err := call.Authorize(Request{UE: ue, AppID: r.AppID, Media: []Media{m}}); err != nil {
		t.Fatalf("update: %v", err)
	}
	call.End()
	c.Wait(context.Background())
	if c.DeleteFailed.Load() != 0 {
		t.Fatal("call not deleted")
	}
	t.Log("call deleted; stop the fake SMF now to release the PDU session (waiting 30 s)")
	select {
	case cause := <-terminated:
		t.Logf("signalling session terminated by the PCF: %s", cause)
	case <-time.After(30 * time.Second):
		t.Log("no termination came; deleting the signalling session")
		sig.End()
	}
	c.Wait(context.Background())
	if c.Open() != 0 {
		t.Fatal("sessions left")
	}
}
