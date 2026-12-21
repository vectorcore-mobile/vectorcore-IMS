package api

import (
	"fmt"
	"log/slog"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"vectorcore-ims/internal/circuit"
	"vectorcore-ims/internal/h248"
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
	cc := circuit.Config{Variant: isup.ITU, OwnPC: 9, Groups: []circuit.Group{{Name: "x1", DPC: 10, Ranges: []circuit.Range{{First: 1, Last: 31}}}},
		Timers: circuit.Timers{T1: 15 * time.Second, T5: 5 * time.Minute, T4: 5 * time.Minute, T12: 15 * time.Second, T13: 5 * time.Minute, T14: 15 * time.Second, T15: 5 * time.Minute,
			T16: 15 * time.Second, T17: 5 * time.Minute, T18: 15 * time.Second, T19: 5 * time.Minute, T20: 15 * time.Second,
			T21: 5 * time.Minute, T22: 15 * time.Second, T23: 5 * time.Minute}}
	sig, err := mgcf.NewSignalling(mc, cc, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	p := MGCF{Version: "test", Signalling: sig}
	h, _ := mgmt.New(mgmt.Options{Title: "t", Version: "1", Metrics: p.Metrics, Register: p.Register})
	for _, c := range []struct {
		method, path string
		code         int
		want         string
	}{
		{"GET", "/api/v1/status", 200, `"sigtran":{"point_code":"0-1-1","isup":0`},
		{"GET", "/api/v1/status", 200, `"circuits":[{"name":"x1","point_code":"0-1-2","circuits":31,"idle":31`},
		{"GET", "/metrics", 200, `mgcf_m3ua_link_active{link="stp1"} 0`},
		{"GET", "/metrics", 200, `mgcf_circuits{group="x1",state="idle"} 31`},
		{"GET", "/api/v1/circuits/x1", 200, `{"cic":1,"state":["idle"]}`},
		{"GET", "/api/v1/circuits/nope", 404, ""},
		{"POST", "/api/v1/circuits/x1/block?first=3&count=2", 202, ""},
		{"GET", "/api/v1/circuits/x1", 200, `{"cic":3,"state":["locally-blocked"]}`},
		{"POST", "/api/v1/circuits/x1/reset?first=40", 422, ""},
		{"POST", "/api/v1/circuits/nope/reset?first=1", 404, ""},
		{"POST", "/api/v1/circuits/x1/explode?first=1", 422, ""},
	} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(c.method, c.path, nil))
		if w.Code != c.code || !strings.Contains(w.Body.String(), c.want) {
			t.Errorf("%s %s: %d %s", c.method, c.path, w.Code, w.Body)
		}
	}
	if !strings.Contains(fmt.Sprint(sigtranStatus(sig).Links), "stp1") {
		t.Error("links")
	}
}

func TestMGCFMEGACO(t *testing.T) {
	hc := h248.Config{MID: "<mgcf.example>", Version: 2, Listen: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Port: 2944, Streams: 1,
		Profiles: []string{"threegimscsiw/7"}, Gateways: []h248.GatewayConfig{{Name: "mgw1", Addrs: []netip.Addr{netip.MustParseAddr("192.0.2.30")}}},
		Timers: h248.Timers{Retransmit: time.Second, RetransmitLong: 4 * time.Second, Max: 25 * time.Second, Pending: 10 * time.Second,
			PendingLimit: 5, ReplyPending: 2 * time.Second, Long: 30 * time.Second}}
	med, err := mgcf.NewMedia(hc, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	p := MGCF{Version: "test", Media: med}
	h, _ := mgmt.New(mgmt.Options{Title: "t", Version: "1", Metrics: p.Metrics, Register: p.Register})
	for _, c := range []struct {
		method, path string
		code         int
		want         string
	}{
		{"GET", "/api/v1/status", 200, `"megaco":{"notifies":0,"termination_changes":0,"gateways":[{"name":"mgw1","connected":false`},
		{"GET", "/metrics", 200, `mgcf_megaco_gateway_registered{gateway="mgw1"} 0`},
		{"POST", "/api/v1/media-gateways/mgw1/reregister", 409, "not connected"},
		{"POST", "/api/v1/media-gateways/mgw1/audit", 409, ""},
		{"GET", "/api/v1/media-gateways/mgw1/service-states?termination=TDM/1/*", 409, ""},
		{"GET", "/api/v1/media-gateways/nope/service-states?termination=a", 404, ""},
		{"POST", "/api/v1/media-gateways/nope/audit", 404, ""},
	} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(c.method, c.path, nil))
		if w.Code != c.code || !strings.Contains(w.Body.String(), c.want) {
			t.Errorf("%s %s: %d %s", c.method, c.path, w.Code, w.Body)
		}
	}
	// Off: 404.
	p = MGCF{Version: "test"}
	h, _ = mgmt.New(mgmt.Options{Title: "t", Version: "1", Metrics: p.Metrics, Register: p.Register})
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("POST", "/api/v1/media-gateways/mgw1/audit", nil))
	if w.Code != 404 || strings.Contains(w.Body.String(), "megaco") {
		t.Errorf("%d %s", w.Code, w.Body)
	}
}
