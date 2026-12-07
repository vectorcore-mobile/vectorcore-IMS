package sbi

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestSplitTarget(t *testing.T) {
	for _, c := range []struct{ in, root, rest string }{
		{"http://192.0.2.1:7777/npcf-policyauthorization/v1/app-sessions/7", "http://192.0.2.1:7777", "/npcf-policyauthorization/v1/app-sessions/7"},
		// TS 29.500 §6.10.2.4 EXAMPLE 1 — the prefix belongs to the apiRoot.
		{"https://example.com/a/b/c/nudm-sdm/v1/x/nssai", "https://example.com/a/b/c", "/nudm-sdm/v1/x/nssai"},
		{"http://h/npcf-policyauthorization/v1/app-sessions?x=1", "http://h", "/npcf-policyauthorization/v1/app-sessions?x=1"},
		// A callback URI: no API name, the whole path stays.
		{"http://h:1/n5/abc/terminate", "http://h:1", "/n5/abc/terminate"},
		{"/npcf-policyauthorization/v1/app-sessions", "", "/npcf-policyauthorization/v1/app-sessions"},
	} {
		root, rest := splitTarget(c.in)
		if root != c.root || rest != c.rest {
			t.Errorf("%s: got %q %q, want %q %q", c.in, root, rest, c.root, c.rest)
		}
	}
}

func TestAPIRoot(t *testing.T) {
	for _, ok := range []string{"http://192.0.2.1:7777", "https://scp.example/1/2/", "http://[2001:db8::1]:80"} {
		if _, err := APIRoot(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "192.0.2.1:7777", "ftp://h", "http://", "http://h/?q=1", "http://u@h"} {
		if _, err := APIRoot(bad); err == nil {
			t.Errorf("%s: accepted", bad)
		}
	}
}

// h2c is a server speaking HTTP/2 without TLS, like a PCF or an SCP.
func h2c(t *testing.T, h http.HandlerFunc) *httptest.Server {
	s := httptest.NewUnstartedServer(h)
	var p http.Protocols
	p.SetUnencryptedHTTP2(true)
	s.Config.Protocols = &p
	s.Start()
	t.Cleanup(s.Close)
	return s
}

func newClient(t *testing.T, scp string) *Client {
	c, err := New(Config{SCP: scp, NFType: "PCSCF", Name: "test", Timeout: time.Second, MaxBody: 1 << 16})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestDirect(t *testing.T) {
	var got *http.Request
	var body string
	pcf := h2c(t, func(w http.ResponseWriter, r *http.Request) {
		got = r
		b, _ := io.ReadAll(r.Body)
		body = string(b)
		w.Header().Set("Location", "http://pcf/x")
		w.WriteHeader(201)
	})
	c := newClient(t, "")
	resp, err := c.Do(context.Background(), Request{Method: "POST", Target: pcf.URL + "/npcf-policyauthorization/v1/app-sessions",
		ContentType: "application/json", Body: []byte(`{}`), Discovery: map[string]string{"target-nf-type": "PCF"}})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Status != 201 || got.ProtoMajor != 2 || body != "{}" {
		t.Fatalf("status %d proto %d body %q", resp.Status, got.ProtoMajor, body)
	}
	if got.Header.Get("User-Agent") != "PCSCF-test" || got.Header.Get("Content-Type") != "application/json" {
		t.Fatalf("headers %v", got.Header)
	}
	// Discovery headers are for an SCP only.
	if got.Header.Get("3gpp-Sbi-Discovery-target-nf-type") != "" || got.Header.Get("3gpp-Sbi-Target-apiRoot") != "" {
		t.Fatalf("SCP headers sent directly: %v", got.Header)
	}
	if _, err := c.Do(context.Background(), Request{Method: "GET", Target: "/npcf-policyauthorization/v1/x"}); err != ErrNoSCP {
		t.Fatalf("no apiRoot, no SCP: %v", err)
	}
}

func TestThroughSCP(t *testing.T) {
	var got []*http.Request
	scp := h2c(t, func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r)
		w.WriteHeader(204)
	})
	c := newClient(t, scp.URL+"/scp/")
	// Delegated discovery: no target apiRoot.
	if _, err := c.Do(context.Background(), Request{Method: "POST", Target: "/npcf-policyauthorization/v1/app-sessions",
		Discovery: map[string]string{"target-nf-type": "PCF", "service-names": "npcf-policyauthorization"}}); err != nil {
		t.Fatal(err)
	}
	// A known resource behind a prefix (TS 29.500 §6.10.2.4, §6.10.2.5).
	if _, err := c.Do(context.Background(), Request{Method: "PATCH", Target: "http://192.0.2.9:7777/p/npcf-policyauthorization/v1/app-sessions/5"}); err != nil {
		t.Fatal(err)
	}
	a, b := got[0], got[1]
	if a.URL.Path != "/scp/npcf-policyauthorization/v1/app-sessions" || a.Header.Get("3gpp-Sbi-Target-apiRoot") != "" ||
		a.Header.Get("3gpp-Sbi-Discovery-target-nf-type") != "PCF" || a.Header.Get("3gpp-Sbi-Discovery-service-names") != "npcf-policyauthorization" ||
		a.Header.Get("3gpp-Sbi-Discovery-requester-nf-type") != "PCSCF" {
		t.Fatalf("create: %s %v", a.URL.Path, a.Header)
	}
	if b.URL.Path != "/scp/npcf-policyauthorization/v1/app-sessions/5" || b.Header.Get("3gpp-Sbi-Target-apiRoot") != "http://192.0.2.9:7777/p" {
		t.Fatalf("patch: %s %v", b.URL.Path, b.Header)
	}
}

func TestBodyLimit(t *testing.T) {
	big := h2c(t, func(w http.ResponseWriter, r *http.Request) { w.Write(make([]byte, 1<<17)) })
	if _, err := newClient(t, "").Do(context.Background(), Request{Method: "GET", Target: big.URL + "/x"}); err == nil {
		t.Fatal("oversized answer read")
	}
}

func TestProblemOf(t *testing.T) {
	r := &Response{Status: 403, Header: http.Header{"Content-Type": {"application/problem+json"}},
		Body: []byte(`{"status":403,"cause":"REQUESTED_SERVICE_NOT_AUTHORIZED"}`)}
	if p := ProblemOf(r); p.Cause != "REQUESTED_SERVICE_NOT_AUTHORIZED" {
		t.Fatalf("%+v", p)
	}
}

func FuzzSplitTarget(f *testing.F) {
	for _, s := range []string{"http://h/npcf-policyauthorization/v1/x", "https://e/a/b/nudm-sdm/v2/y?q", "/x", "http://[::1]:1/n5/z/terminate", "%"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		root, rest := splitTarget(s)
		if root == "" && rest != s {
			t.Fatalf("%q: lost the target", s)
		}
	})
}

func FuzzProblemOf(f *testing.F) {
	f.Add([]byte(`{"cause":"X","status":500}`))
	f.Add([]byte(`{"cause":1}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		ProblemOf(&Response{Header: http.Header{"Content-Type": {"application/problem+json"}}, Body: b})
	})
}
