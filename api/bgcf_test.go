package api

import (
	"net/http/httptest"
	"strings"
	"testing"

	"vectorcore-ims/internal/mgmt"
)

func TestBGCFRoutes(t *testing.T) {
	p := BGCF{Version: "test"}
	h, _ := mgmt.New(mgmt.Options{Title: "t", Version: "1", Metrics: p.Metrics, Register: p.Register})
	for _, c := range []struct {
		path string
		code int
		body string
	}{
		{"/api/v1/health", 200, `"ok"`},
		{"/api/v1/status", 200, `"role":"bgcf"`},
		{"/api/v1/status", 200, `"routes":[]`},
		{"/api/v1/logs", 200, "[]"},
		{"/metrics", 200, "bgcf_given_up_total 0"},
		{"/metrics", 200, `bgcf_build_info{version="test"} 1`},
		{"/api/v1/calls", 404, ""},
	} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", c.path, nil))
		if w.Code != c.code || !strings.Contains(w.Body.String(), c.body) {
			t.Errorf("%s: %d %q", c.path, w.Code, w.Body)
		}
	}
}
