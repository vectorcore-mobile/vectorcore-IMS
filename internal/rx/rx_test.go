package rx

import (
	"context"
	"log/slog"
	"net"
	"net/netip"
	"testing"
	"time"

	"vectorcore-ims/internal/diameter"
	"vectorcore-ims/internal/diameter/codec"
)

// A whole session over a real connection to a small Diameter server.
func TestOverDiameter(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	log := slog.New(slog.DiscardHandler)
	base := diameter.Config{Name: "a", Address: l.Addr().String(), Transport: "tcp", LocalFQDN: "af", LocalRealm: "r", ProductName: "t",
		PeerFQDN: "dra", VendorID: codec.Vendor3GPP, AppIDs: []uint32{AppID}, DialTimeout: time.Second, CapabilityTimeout: time.Second,
		DisconnectTimeout: time.Second, ReconnectInterval: time.Second, WatchdogInterval: 10 * time.Second, MaxMessageBytes: 65536, QueueLength: 10}
	got := make(chan *codec.Message, 5)
	sc := base
	sc.LocalFQDN, sc.PeerFQDN = "dra", "af"
	server, err := diameter.NewPeer(sc, func(m *codec.Message) *codec.Message {
		got <- m
		return codec.NewAnswer(m).Add(m.FindAVP(codec.CodeSessionID, 0), codec.NewUint32(codec.CodeResultCode, 0, 0x40, 2001),
			codec.NewString(codec.CodeOriginHost, 0, 0x40, "pcrf")).Build()
	}, log)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		if c, err := l.Accept(); err == nil {
			_ = server.RunInbound(ctx, c)
		}
	}()
	client, err := New(Config{LocalFQDN: "af", LocalRealm: "r", DestinationRealm: "epc", AnswerTimeout: 2 * time.Second}, log)
	if err != nil {
		t.Fatal(err)
	}
	peer, err := diameter.NewPeer(base, client.Handle, log)
	if err != nil {
		t.Fatal(err)
	}
	pool, err := diameter.NewPool(log, diameter.Backup, peer)
	if err != nil {
		t.Fatal(err)
	}
	client.Attach(pool)
	go pool.Start(ctx)
	for i := 0; pool.Status()[0].State != diameter.StateOpen.String(); i++ {
		if i > 300 {
			t.Fatal("not open")
		}
		time.Sleep(10 * time.Millisecond)
	}
	aborted := make(chan uint32, 1)
	s := client.NewSession(func(c uint32) { aborted <- c })
	r := Request{UE: netip.MustParseAddr("2001:db8::7"), SIPURI: "sip:a@b", Media: []Media{{Number: 1, Status: Enabled}}}
	for range 2 {
		if err := s.Authorize(r); err != nil {
			t.Fatal(err)
		}
	}
	m := <-got
	if len(got) != 0 || m.Header.AppID != AppID || m.Header.CommandCode != cmdAA || len(m.FindAVP(avpFramedIPv6Prefix, 0).Data) != 18 ||
		m.AVPs[0].Code != codec.CodeSessionID {
		t.Error("AA-Request")
	}
	// The server aborts; our answer comes back.
	ans, err := server.Request(ctx, codec.NewRequest(cmdAS, AppID).Add(m.FindAVP(codec.CodeSessionID, 0), u32(avpAbortCause, gpp, 2)).Build())
	if err != nil || result(ans) != 2001 || <-aborted != 2 {
		t.Error("abort", err)
	}
	s.End()
	s.End()
	client.Wait(ctx)
	if m := <-got; m.Header.CommandCode != cmdST || len(got) != 0 || client.Open() != 0 {
		t.Error("termination")
	}
	if s.Authorize(r) != ErrEnded {
		t.Error("used after its end")
	}
}

type slowServer struct {
	release chan struct{}
	got     chan uint32
}

func (s slowServer) Request(_ context.Context, m *codec.Message) (*codec.Message, error) {
	s.got <- m.Header.CommandCode
	if m.Header.CommandCode == cmdAA {
		<-s.release
	}
	return codec.NewAnswer(m).Add(codec.NewUint32(codec.CodeResultCode, 0, 0x40, 2001)).Build(), nil
}

// A session that ends before its answer came is still closed, after the answer
// (TS 29.214 §4.4.4). End does not block meanwhile.
func TestEndWhileWaiting(t *testing.T) {
	c, err := New(Config{LocalFQDN: "af", LocalRealm: "r", DestinationRealm: "epc", AnswerTimeout: time.Minute}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	s := slowServer{make(chan struct{}), make(chan uint32, 5)}
	c.Attach(s)
	x := c.NewSession(nil)
	done := make(chan error, 1)
	go func() { done <- x.Authorize(Request{UE: netip.MustParseAddr("198.18.0.1"), Signalling: true}) }()
	if <-s.got != cmdAA {
		t.Fatal("no AA-Request")
	}
	x.End()
	if len(s.got) != 0 {
		t.Error("closed before the answer")
	}
	close(s.release)
	if err := <-done; err != nil {
		t.Error(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c.Wait(ctx)
	if len(s.got) != 1 || <-s.got != cmdST || c.Open() != 0 {
		t.Error("not closed")
	}
}

// TS 29.214 A.1 — the service of an emergency call goes in Service-URN.
func TestServiceURN(t *testing.T) {
	var found *codec.AVP
	for _, a := range (Request{ServiceURN: "sos.police"}).serviceAVPs() {
		if a.Code == avpServiceURN {
			found = a
		}
	}
	if found == nil || found.VendorID != gpp || string(found.Data) != "sos.police" || found.Flags&codec.FlagMandatory == 0 {
		t.Fatalf("Service-URN %+v", found)
	}
	for _, a := range (Request{}).serviceAVPs() {
		if a.Code == avpServiceURN {
			t.Error("Service-URN without an emergency call")
		}
	}
}
