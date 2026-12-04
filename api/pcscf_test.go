package api

import (
	"log/slog"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"

	"vectorcore-ims/internal/logs"
	"vectorcore-ims/internal/mgmt"
)

func TestRoutes(t *testing.T) {
	p := PCSCF{Version: "test"}
	h, _ := mgmt.New(mgmt.Options{Title: "t", Version: "1", Metrics: p.Metrics, Register: p.Register,
		UI: fstest.MapFS{"index.html": {Data: []byte("HOME")}, "assets/a.js": {Data: []byte("JS")}}})
	for _, c := range []struct {
		method, path string
		code         int
		body         string
	}{
		{"GET", "/api/v1/health", 200, `"ok"`},
		{"GET", "/api/v1/status", 200, `"role":"pcscf"`},
		{"GET", "/api/v1/registrations", 200, "[]"},
		{"GET", "/api/v1/calls", 200, "[]"},
		{"GET", "/api/v1/logs", 200, "[]"},
		{"GET", "/metrics", 200, "pcscf_sip_tcp_open 0"},
		{"GET", "/api/v1/nope", 404, ""},
		{"GET", "/", 200, "HOME"},
		{"GET", "/some/page", 200, "HOME"},
		{"GET", "/assets/a.js", 200, "JS"},
		{"GET", "/missing.js", 404, ""},
		{"POST", "/", 405, ""},
	} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(c.method, c.path, nil))
		if w.Code != c.code || !strings.Contains(w.Body.String(), c.body) {
			t.Errorf("%s %s: %d %q", c.method, c.path, w.Code, w.Body)
		}
	}
}

func TestLogs(t *testing.T) {
	r := logs.NewRing(5)
	slog.New(r.Handler(slog.LevelInfo)).Warn("rtpengine does not work", "server", "198.18.9.9:2223")
	p := PCSCF{Version: "test", Logs: r}
	h, _ := mgmt.New(mgmt.Options{Title: "t", Version: "1", Register: p.Register})
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/api/v1/logs", nil))
	want := `"level":"WARN","message":"rtpengine does not work","fields":[{"key":"server","value":"198.18.9.9:2223"}]`
	if w.Code != 200 || !strings.Contains(w.Body.String(), want) {
		t.Errorf("%d %s", w.Code, w.Body)
	}
}
