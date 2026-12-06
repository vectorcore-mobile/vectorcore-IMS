package api

import (
	"net/http/httptest"
	"strings"
	"testing"

	"vectorcore-ims/internal/mgmt"
)

func TestECSCFRoutes(t *testing.T) {
	p := ECSCF{Version: "test"}
	h, _ := mgmt.New(mgmt.Options{Title: "t", Version: "1", Metrics: p.Metrics, Register: p.Register})
	for _, c := range []struct {
		method, path string
		code         int
		body         string
	}{
		{"GET", "/api/v1/health", 200, `"ok"`},
		{"GET", "/api/v1/status", 200, `"role":"ecscf"`},
		{"GET", "/api/v1/status", 200, `"routes":[]`},
		{"GET", "/api/v1/calls", 200, "[]"},
		{"GET", "/api/v1/logs", 200, "[]"},
		{"DELETE", "/api/v1/calls?id=c1", 503, ""},
		{"DELETE", "/api/v1/calls", 422, ""},
		{"GET", "/metrics", 200, "ecscf_emergency_total 0"},
		{"GET", "/metrics", 200, `ecscf_build_info{version="test"} 1`},
		{"GET", "/api/v1/registrations", 404, ""},
	} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(c.method, c.path, nil))
		if w.Code != c.code || !strings.Contains(w.Body.String(), c.body) {
			t.Errorf("%s %s: %d %q", c.method, c.path, w.Code, w.Body)
		}
	}
}
