package xfrm

import (
	"bytes"
	"net"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
)

// set is one registration's four associations as seen by the network side, and
// by the phone when phone is true.
func set(phone bool, enc []byte) []TransportSA {
	us, ue := net.ParseIP("192.0.2.1").To4(), net.ParseIP("192.0.2.2").To4()
	const pc, ps, uc, usPort = 5102, 6102, 7002, 7003
	up := func(sp, dp uint16, spi uint32, id int) TransportSA {
		return TransportSA{Src: ue, Dst: us, SrcPort: sp, DstPort: dp, SPI: spi, Reqid: id, Inbound: !phone}
	}
	down := func(sp, dp uint16, spi uint32, id int) TransportSA {
		return TransportSA{Src: us, Dst: ue, SrcPort: sp, DstPort: dp, SPI: spi, Reqid: id, Inbound: phone}
	}
	l := []TransportSA{up(uc, ps, 4101, 1), down(ps, uc, 1234, 2), down(pc, usPort, 1235, 3), up(usPort, pc, 4100, 4)}
	for i := range l {
		l[i].IntKey, l[i].EncKey = bytes.Repeat([]byte{7}, 20), enc
		l[i].ReplayWindow, l[i].Priority = 32, 100
	}
	return l
}

func do(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func counts(t *testing.T) (int, int) {
	t.Helper()
	s, err := netlink.XfrmStateList(netlink.FAMILY_V4)
	do(t, err)
	p, err := netlink.XfrmPolicyList(netlink.FAMILY_V4)
	do(t, err)
	n := 0
	for _, x := range p {
		if len(x.Tmpls) > 0 {
			n++
		}
	}
	return len(s), n
}

func TestTransportAddRemove(t *testing.T) {
	inFreshNetns(t)
	l := set(false, nil)
	do(t, AddTransport(l))
	if s, p := counts(t); s != 4 || p != 8 {
		t.Fatalf("%d SAs, %d policies", s, p)
	}
	// Nothing is left behind, and nothing existing is lost, when a step fails.
	clash := set(false, nil)
	clash[0].SPI, clash[0].SrcPort = 5000, 7100
	if AddTransport(clash) == nil {
		t.Error("clash accepted")
	}
	if s, p := counts(t); s != 4 || p != 8 {
		t.Errorf("after a clash: %d SAs, %d policies", s, p)
	}
	do(t, RemoveTransport(l))
	do(t, RemoveTransport(l))
	if s, p := counts(t); s != 0 || p != 0 {
		t.Errorf("left: %d SAs, %d policies", s, p)
	}
	do(t, AddTransport(l))
	do(t, FlushTransport(net.ParseIP("192.0.2.1"), []uint16{1}))
	if s, p := counts(t); s != 4 || p != 8 {
		t.Errorf("flush took others: %d SAs, %d policies", s, p)
	}
	do(t, FlushTransport(net.ParseIP("192.0.2.1"), []uint16{5102, 6102}))
	if s, p := counts(t); s != 0 || p != 0 {
		t.Errorf("flush left: %d SAs, %d policies", s, p)
	}
	l[0].IntKey = nil
	if AddTransport(l) == nil {
		t.Error("no key accepted")
	}
}

// Two network namespaces joined by a cable: protected packets get through,
// unprotected packets to a protected port do not.
func TestTransportTraffic(t *testing.T) {
	for name, enc := range map[string][]byte{"null": nil, "aes-cbc": bytes.Repeat([]byte{9}, 16), "rfc4106(gcm(aes))": nil, "rfc4543(gcm(aes))": nil} {
		set := func(phone bool, enc []byte) []TransportSA {
			l := set(phone, enc)
			for i := range l {
				if strings.HasPrefix(name, "rfc") {
					l[i].AEAD, l[i].AEADKey = name, bytes.Repeat([]byte{5}, 20)
				}
			}
			return l
		}
		t.Run(name, func(t *testing.T) {
			inFreshNetns(t)
			runtime.LockOSThread()
			us, err := netns.Get()
			do(t, err)
			ue, err := netns.New() // now in the phone's namespace
			do(t, err)
			defer us.Close()
			defer ue.Close()
			do(t, netns.Set(us))
			do(t, netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "a"}, PeerName: "b", PeerNamespace: netlink.NsFd(int(ue))}))
			up := func(dev, addr string) {
				k, err := netlink.LinkByName(dev)
				do(t, err)
				a, err := netlink.ParseAddr(addr)
				do(t, err)
				do(t, netlink.AddrAdd(k, a))
				do(t, netlink.LinkSetUp(k))
			}
			up("a", "192.0.2.1/24")
			do(t, AddTransport(set(false, enc)))
			server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: 6102})
			do(t, err)
			defer server.Close()
			tcp, err := net.Listen("tcp4", "192.0.2.1:6102")
			do(t, err)
			defer tcp.Close()
			do(t, netns.Set(ue))
			up("b", "192.0.2.2/24")
			phone := set(true, enc)
			do(t, AddTransport(phone))
			// Also proves that the phone's own port is part of the rule.
			client, err := net.DialUDP("udp4", &net.UDPAddr{IP: net.ParseIP("192.0.2.2"), Port: 7002}, &net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: 6102})
			do(t, err)
			defer client.Close()
			buf := make([]byte, 64)
			got := func() string {
				server.SetReadDeadline(time.Now().Add(time.Second))
				n, _, err := server.ReadFromUDP(buf)
				if os.IsTimeout(err) {
					return ""
				}
				do(t, err)
				return string(buf[:n])
			}
			_, err = client.Write([]byte("hello"))
			do(t, err)
			if g := got(); g != "hello" {
				t.Fatalf("protected packet: %q", g)
			}
			_, err = server.WriteToUDP([]byte("back"), &net.UDPAddr{IP: net.ParseIP("192.0.2.2"), Port: 7002})
			do(t, err)
			client.SetReadDeadline(time.Now().Add(time.Second))
			if n, err := client.Read(buf); err != nil || string(buf[:n]) != "back" {
				t.Fatal("answer:", err)
			}
			d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP("192.0.2.2"), Port: 7002}, Timeout: 2 * time.Second}
			c, err := d.Dial("tcp4", "192.0.2.1:6102")
			do(t, err)
			c.Close()
			st, err := netlink.XfrmStateGet(phone[0].state())
			do(t, err)
			if st.Statistics.Replay != 0 || st.Statistics.Failed != 0 {
				t.Errorf("%+v", st.Statistics)
			}
			// The same packet without protection.
			do(t, RemoveTransport(phone))
			_, err = client.Write([]byte("plain"))
			do(t, err)
			if g := got(); g != "" {
				t.Errorf("unprotected packet got through: %q", g)
			}
		})
	}
}
