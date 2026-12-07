package api

import (
	"net/http/httptest"
	"strings"
	"testing"

	"vectorcore-ims/internal/mgmt"
)

func TestSCSCFRoutes(t *testing.T) {
	p := SCSCF{Version: "test"}
	h, _ := mgmt.New(mgmt.Options{Title: "t", Version: "1", Metrics: p.Metrics, Register: p.Register})
	for _, c := range []struct {
		path string
		code int
		body string
	}{
		{"/api/v1/health", 200, `"ok"`},
		{"/api/v1/status", 200, `"role":"scscf"`},
		{"/api/v1/registrations", 200, "[]"},
		{"/api/v1/logs", 200, "[]"},
		{"/metrics", 200, `scscf_build_info{version="test"} 1`},
		{"/api/v1/calls", 200, "[]"},
	} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", c.path, nil))
		if w.Code != c.code || !strings.Contains(w.Body.String(), c.body) {
			t.Errorf("%s: %d %q", c.path, w.Code, w.Body)
		}
	}
}

// DELETE /registrations needs the public query parameter.
func TestSCSCFDeregisterRoute(t *testing.T) {
	p := SCSCF{Version: "test"}
	h, _ := mgmt.New(mgmt.Options{Title: "t", Version: "1", Metrics: p.Metrics, Register: p.Register})
	for _, c := range []struct {
		path string
		code int
	}{
		{"/api/v1/registrations", 422},
		{"/api/v1/registrations?public=tel:%2B15550100", 503},
	} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("DELETE", c.path, nil))
		if w.Code != c.code {
			t.Errorf("%s: %d %q", c.path, w.Code, w.Body)
		}
	}
}
