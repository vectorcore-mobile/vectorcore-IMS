package proxy

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"testing"
	"time"

	"vectorcore-ims/internal/sip"
	"vectorcore-ims/internal/transport"
	"vectorcore-ims/internal/txn"
)

type fixed struct{ hop Hop }

func (f fixed) Local(sip.URI) bool      { return false }
func (f fixed) Route(*Request) Decision { return Decision{Hops: []Hop{f.hop}} }

// udpTCPPair listens on UDP and TCP with the same free port on loopback. The
// TCP port may be taken although the UDP one was free (CI runner, 2026-12-08:
// "bind: address already in use"): then a new port is tried.
func udpTCPPair(t *testing.T) (net.PacketConn, net.Listener) {
	t.Helper()
	for range 20 {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		ln, err := net.Listen("tcp", pc.LocalAddr().String())
		if err == nil {
			return pc, ln
		}
		_ = pc.Close()
	}
	t.Fatal("no port free for both UDP and TCP")
	return nil, nil
}

// The whole stack over real sockets: phone -> proxy -> server and back.
func TestRealSockets(t *testing.T) {
	log := slog.New(slog.DiscardHandler)
	for _, tc := range [][2]string{{"udp", "udp"}, {"tcp", "tcp"}, {"udp", "tcp"}, {"tcp", "udp"}} {
		t.Run(tc[0]+" to "+tc[1], func(t *testing.T) {
			far, ln := udpTCPPair(t)
			defer far.Close()
			defer ln.Close()
			p, err := New(Config{TimerC: timerC, Schemes: []string{"sip"}},
				fixed{Hop{Dest: transport.Dest{Network: tc[1], Addr: netip.MustParseAddrPort(far.LocalAddr().String())}, Timers: timers}}, log)
			if err != nil {
				t.Fatal(err)
			}
			srv, err := transport.Listen(netip.MustParseAddrPort("127.0.0.1:0"), transport.Limits{MaxMessageBytes: 65535, MaxTCPConnections: 10,
				TCPIdleTimeout: 5 * time.Second, TCPConnectTimeout: time.Second, TCPWriteTimeout: time.Second, TCPQueue: 10}, log)
			if err != nil {
				t.Fatal(err)
			}
			l, err := txn.New(txn.Config{SentBy: srv.Addr(), MaxTransactions: 10, ServerTimers: func(transport.Source) txn.Timers { return timers }}, srv, p, log)
			if err != nil {
				t.Fatal(err)
			}
			p.Attach(l, srv)
			srv.Start(l)
			defer func() {
				c, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				defer cancel()
				if err := srv.Close(c); err != nil {
					t.Error(err)
				}
			}()
			go func() { // the server answers one request
				buf := make([]byte, 65535)
				if tc[1] == "udp" {
					n, from, err := far.ReadFrom(buf)
					if m, perr := sip.ParseDatagram(buf[:n]); err == nil && perr == nil {
						_, _ = far.WriteTo(sip.NewResponse(m, 200, "far").Bytes(), from)
					}
					return
				}
				c, err := ln.Accept()
				if err != nil {
					return
				}
				n, _ := c.Read(buf)
				if m, err := sip.ParseDatagram(buf[:n]); err == nil {
					_, _ = c.Write(sip.NewResponse(m, 200, "far").Bytes())
				}
				_, _ = c.Read(buf) // stay open
			}()
			ue, err := net.Dial(tc[0], srv.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer ue.Close()
			_, _ = fmt.Fprintf(ue, "MESSAGE sip:b@x SIP/2.0\r\nVia: SIP/2.0/%s %s;rport;branch=z9hG4bKnet\r\nFrom: <sip:a@x>;tag=1\r\nTo: <sip:b@x>\r\nCall-ID: c\r\nCSeq: 1 MESSAGE\r\nContent-Length: 2\r\n\r\nhi", tc[0], ue.LocalAddr())
			_ = ue.SetReadDeadline(time.Now().Add(3 * time.Second))
			buf := make([]byte, 65535)
			n, err := ue.Read(buf)
			if err != nil {
				t.Fatal(err)
			}
			m, err := sip.ParseDatagram(buf[:n])
			if err != nil || m.StatusCode != 200 || m.Count("Via") != 1 {
				t.Fatalf("%v %s", err, buf[:n])
			}
		})
	}
}
