package api

import (
	"fmt"
	"log/slog"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"vectorcore-ims/internal/isup"
	"vectorcore-ims/internal/m3ua"
	"vectorcore-ims/internal/mgmt"
	"vectorcore-ims/roles/mgcf"
)

func TestMGCFRoutes(t *testing.T) {
	p := MGCF{Version: "test"}
	h, _ := mgmt.New(mgmt.Options{Title: "t", Version: "1", Metrics: p.Metrics, Register: p.Register})
	for _, c := range []struct {
		method, path string
		code         int
		body         string
	}{
		{"GET", "/api/v1/health", 200, `"ok"`},
		{"GET", "/api/v1/status", 200, `"role":"mgcf"`},
		{"GET", "/api/v1/status", 200, `"trunks":[]`},
		{"GET", "/api/v1/calls", 200, "[]"},
		{"DELETE", "/api/v1/calls?id=c1", 503, ""},
		{"DELETE", "/api/v1/calls", 422, ""},
		{"GET", "/api/v1/logs", 200, "[]"},
		{"GET", "/metrics", 200, "mgcf_calls 0"},
		{"GET", "/metrics", 200, `mgcf_build_info{version="test"} 1`},
	} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(c.method, c.path, nil))
		if w.Code != c.code || !strings.Contains(w.Body.String(), c.body) {
			t.Errorf("%s %s: %d %q", c.method, c.path, w.Code, w.Body)
		}
	}
}

func TestMGCFSIGTRAN(t *testing.T) {
	mc := m3ua.Config{PointCode: 9, Format: m3ua.ITU, NI: 2, Streams: 2, Destinations: []m3ua.PointCode{10},
		Links:  []m3ua.LinkConfig{{Name: "stp1", Remote: []netip.Addr{netip.MustParseAddr("192.0.2.20")}, Port: 2905, TrafficMode: m3ua.Override}},
		Timers: m3ua.Timers{Ack: time.Second, Connect: time.Second, Reconnect: time.Second}}
	sig, err := mgcf.NewSignalling(mc, isup.ITU, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	p := MGCF{Version: "test", Signalling: sig}
	h, _ := mgmt.New(mgmt.Options{Title: "t", Version: "1", Metrics: p.Metrics, Register: p.Register})
	for path, want := range map[string]string{
		"/api/v1/status": `"sigtran":{"point_code":"0-1-1","isup":0`,
		"/metrics":       `mgcf_m3ua_link_active{link="stp1"} 0`,
	} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != 200 || !strings.Contains(w.Body.String(), want) {
			t.Errorf("%s: %d %s", path, w.Code, w.Body)
		}
	}
	if !strings.Contains(fmt.Sprint(sigtranStatus(sig).Links), "stp1") {
		t.Error("links")
	}
}
