package flood

import (
	"net/netip"
	"testing"
	"testing/synctest"
	"time"
)

var a, b = netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")

func lim(t *testing.T) *Limiter {
	l, err := New(Config{Window: 2 * time.Second, Limit: 3, Ban: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func TestLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := lim(t)
		for i := 0; i < 3; i++ {
			if v := l.Count(a); v != Allowed {
				t.Fatalf("message %d: %v", i+1, v)
			}
		}
		if l.Count(b) != Allowed {
			t.Error("another address is counted apart")
		}
		if l.Count(a) != NewBan || l.Count(a) != StillBanned {
			t.Fatal("4th message does not ban")
		}
		if _, ok := l.Banned()[a]; !ok || len(l.Banned()) != 1 {
			t.Errorf("banned: %v", l.Banned())
		}
		time.Sleep(59 * time.Second)
		if l.Count(a) != StillBanned {
			t.Error("ban ended early")
		}
		time.Sleep(time.Second)
		if l.Count(a) != Allowed || len(l.Banned()) != 0 {
			t.Error("ban did not end")
		}
	})
}

func TestNewWindow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := lim(t)
		for i := 0; i < 3; i++ {
			l.Count(a)
		}
		time.Sleep(2 * time.Second)
		for i := 0; i < 3; i++ {
			if l.Count(a) != Allowed {
				t.Fatal("a new window starts at zero")
			}
		}
	})
}

func TestMappedAddress(t *testing.T) {
	l := lim(t)
	m := netip.AddrFrom16(a.As16())
	for i := 0; i < 3; i++ {
		l.Count(m)
	}
	if l.Count(a) != NewBan {
		t.Error("IPv4-mapped and plain IPv4 are counted apart")
	}
}

func TestSweep(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := lim(t)
		l.Count(a)
		for i := 0; i < 4; i++ {
			l.Count(b)
		}
		time.Sleep(3 * time.Second)
		l.Count(netip.MustParseAddr("192.0.2.3"))
		if _, ok := l.seen[a]; ok {
			t.Error("idle entry kept")
		}
		if _, ok := l.seen[b]; !ok {
			t.Error("banned entry dropped")
		}
	})
}

func TestConfig(t *testing.T) {
	for _, c := range []Config{{0, 1, time.Second}, {time.Second, 0, time.Second}, {time.Second, 1, 0}} {
		if _, err := New(c); err == nil {
			t.Errorf("%+v accepted", c)
		}
	}
}
