package lrf_test

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"vectorcore-ims/internal/multipart"
	"vectorcore-ims/internal/proxy"
	"vectorcore-ims/internal/resolve"
	"vectorcore-ims/internal/sip"
	"vectorcore-ims/internal/transport"
	"vectorcore-ims/internal/txn"
	"vectorcore-ims/roles/ecscf"
	"vectorcore-ims/roles/lrf"
)

type noDNS struct{}

func (noDNS) LookupNAPTR(context.Context, string) ([]resolve.NAPTR, error) {
	return nil, errors.New("no")
}
func (noDNS) LookupSRV(context.Context, string, string, string) (string, []*net.SRV, error) {
	return "", nil, errors.New("no")
}
func (noDNS) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return nil, errors.New("no")
}

var timers = txn.Timers{T1: 500 * time.Millisecond, T2: 4 * time.Second, T4: 5 * time.Second, D: 32 * time.Second}

// listen opens a SIP transport on a free loopback port (UDP and TCP).
func listen(t *testing.T) *transport.Server {
	t.Helper()
	srv, err := transport.Listen(netip.MustParseAddrPort("127.0.0.1:0"), transport.Limits{MaxMessageBytes: 65535,
		MaxTCPConnections: 10, TCPIdleTimeout: 5 * time.Second, TCPConnectTimeout: time.Second, TCPWriteTimeout: time.Second, TCPQueue: 10},
		slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		c, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Close(c)
	})
	return srv
}

// run puts a router behind the proxy and transaction layers, as cmd/* do.
func run(t *testing.T, srv *transport.Server, r proxy.Router) *txn.Layer {
	t.Helper()
	log := slog.New(slog.DiscardHandler)
	px, err := proxy.New(proxy.Config{TimerC: 181 * time.Second, Schemes: []string{"sip", "sips", "tel", "urn"}}, r, log)
	if err != nil {
		t.Fatal(err)
	}
	layer, err := txn.New(txn.Config{SentBy: srv.Addr(), MaxTransactions: 100,
		ServerTimers: func(transport.Source) txn.Timers { return timers }}, srv, px, log)
	if err != nil {
		t.Fatal(err)
	}
	px.Attach(layer, srv)
	srv.Start(layer)
	return layer
}

// A 911 call through the E-CSCF and the LRF over real sockets (TS 24.229
// §5.11.3, §5.12.2): the LRF asks the (fake) GMLC, answers 300, and the PSAP
// gets the INVITE with the network's location by value.
func TestEmergencyCallWithLRF(t *testing.T) {
	gmlc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<svc_result ver="3.5.0"><eme_lia ver="3.5.0"><eme_pos><msid>15550001111</msid><pd>` +
			`<time utc_off="+0000">20261212100000</time><shape><CircularArea srsName="www.epsg.org#4326">` +
			`<coord><X>39 49 41.880N</X><Y>98 34 46.200W</Y></coord><radius>250</radius></CircularArea></shape></pd></eme_pos></eme_lia></svc_result>`))
	}))
	defer gmlc.Close()
	psap, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer psap.Close()
	ue, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ue.Close()
	loopback := []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}

	lrfSIP := listen(t)
	l, err := lrf.New(lrf.Settings{Addr: lrfSIP.Addr(), Host: "lrf.test", Trusted: loopback, IOI: "ims.test",
		Routes: map[string][]string{"urn:service:sos": {"sip:" + psap.LocalAddr().String() + ";lr"}},
		Locate: true, GMLC: lrf.GMLC{URL: gmlc.URL, ClientID: "lrf", Password: "pw", Timeout: 2 * time.Second}},
		slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	run(t, lrfSIP, l)

	eSIP := listen(t)
	e, err := ecscf.New(ecscf.Settings{Addr: eSIP.Addr(), Host: "ecscf.test", Trusted: loopback, IOI: "ims.test",
		Numbers: map[string]string{"911": "urn:service:sos"}, AnswerNumber: "911",
		// The default route is a port nobody answers on: the call must go
		// to the LRF's PSAP.
		Routes:      map[string][]ecscf.Target{"urn:service:sos": {{PSAP: "sip:127.0.0.1:9;lr"}}},
		PSAPTimeout: time.Second, ForgetAfter: time.Hour, Timers: timers, DNSTimeout: time.Second,
		LRF: ecscf.LRF{Enabled: true, URI: "sip:" + lrfSIP.Addr().String() + ";transport=tcp;lr", Timeout: 6 * time.Second, ByValue: true}},
		noDNS{}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	e.Attach(run(t, eSIP, e))

	sdp := "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 4000 RTP/AVP 0\r\n"
	invite := "INVITE urn:service:sos SIP/2.0\r\n" +
		"Via: SIP/2.0/UDP " + ue.LocalAddr().String() + ";branch=z9hG4bK" + strconv.FormatInt(time.Now().UnixNano(), 36) + "\r\n" +
		"Max-Forwards: 69\r\nRoute: <sip:" + eSIP.Addr().String() + ";lr>\r\n" +
		"From: <sip:+15550001111@ims.test>;tag=ue\r\nTo: <urn:service:sos>\r\nCall-ID: e2e-lrf\r\nCSeq: 1 INVITE\r\n" +
		"Contact: <sip:" + ue.LocalAddr().String() + ">\r\n" +
		"P-Asserted-Identity: <tel:+15550001111>\r\n" +
		"Content-Type: application/sdp\r\nContent-Length: " + strconv.Itoa(len(sdp)) + "\r\n\r\n" + sdp
	if _, err := ue.WriteTo([]byte(invite), net.UDPAddrFromAddrPort(eSIP.Addr())); err != nil {
		t.Fatal(err)
	}

	_ = psap.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 65535)
	n, from, err := psap.ReadFrom(buf)
	if err != nil {
		t.Fatalf("no INVITE at the PSAP: %v", err)
	}
	m, err := sip.ParseDatagram(buf[:n])
	if err != nil {
		t.Fatal(err)
	}
	if m.Method != "INVITE" || m.RequestURI != "urn:service:sos" || m.Get("Geolocation-Routing") != "yes" {
		t.Fatalf("%s", m.Bytes())
	}
	geo := m.Get("Geolocation")
	body, err := multipart.Parse(m.Get("Content-Type"), m.Body)
	if err != nil || len(body.Parts) != 2 || string(body.Parts[0].Content) != sdp ||
		!strings.HasPrefix(geo, "<cid:") || body.Parts[1].Header["content-id"] != "<"+strings.TrimSuffix(strings.TrimPrefix(geo, "<cid:"), ">")+">" {
		t.Fatalf("%v\n%s", err, m.Bytes())
	}
	pidf := string(body.Parts[1].Content)
	if !strings.Contains(pidf, "<gml:pos>39.828300 -98.579500</gml:pos>") || !strings.Contains(pidf, ">250.0</gs:radius>") {
		t.Errorf("PIDF-LO:\n%s", pidf)
	}
	// The PSAP answers busy: the E-CSCF tries its own route next (§5.11.3),
	// which does not answer; the phone gets a final response.
	_, _ = psap.WriteTo(sip.NewResponse(m, 486, "psap").Bytes(), from)
	_ = ue.SetReadDeadline(time.Now().Add(20 * time.Second))
	for {
		n, _, err := ue.ReadFrom(buf)
		if err != nil {
			t.Fatalf("no final response at the phone: %v", err)
		}
		r, err := sip.ParseDatagram(buf[:n])
		if err == nil && r.StatusCode >= 200 {
			if e.LRFRedirects.Load() != 1 || e.LRFFallbacks.Load() != 0 {
				t.Errorf("LRF counters %d %d", e.LRFRedirects.Load(), e.LRFFallbacks.Load())
			}
			return
		}
	}
}
