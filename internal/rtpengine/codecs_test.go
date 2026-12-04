package rtpengine

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// prober adds only AMR and PCMU to an offer, like rtpengine with those codecs.
type prober struct {
	mu   sync.Mutex
	open map[string]bool
	dead bool
	fail string
}

func (p *prober) Exchange(_ context.Context, _ netip.AddrPort, b []byte) ([]byte, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	d, err := decode(b)
	if err != nil || p.dead {
		return nil, errors.New("silent")
	}
	id, _ := d["call-id"].(string)
	switch d["command"] {
	case "ping":
		return []byte("d6:result4:ponge"), nil
	case "delete":
		delete(p.open, id)
		return []byte("d6:result2:oke"), nil
	}
	p.open[id] = true
	name := d["codec"].(dict)["transcode"].([]any)[0].(string)
	if name == p.fail {
		return nil, errors.New("silent")
	}
	sdp := d["sdp"].(string)
	if strings.Contains(sdp, " "+name+"/") {
		return nil, errors.New("the tested codec was already offered")
	}
	if name == "AMR" || name == "PCMU" {
		sdp += "a=rtpmap:96 " + name + "/8000\r\n"
	}
	return encode(nil, dict{"result": "ok", "sdp": sdp}), nil
}

func TestCodecs(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := &prober{open: map[string]bool{}, fail: "AMR"}
		c, err := New(Config{Servers: []netip.AddrPort{one}, Timeout: time.Second, Retransmit: 100 * time.Millisecond,
			PingInterval: 10 * time.Second, Codecs: []string{"AMR-WB", "AMR", "PCMU", "iLBC"}}, p, slog.New(slog.DiscardHandler))
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		check := func(when, want string) {
			t.Helper()
			synctest.Wait()
			var got []string
			for _, x := range c.Status()[0].Codecs {
				got = append(got, x.State)
			}
			if g := strings.Join(got, " "); g != want {
				t.Errorf("%s: %s", when, g)
			}
			p.mu.Lock()
			defer p.mu.Unlock()
			if len(p.open) != 0 {
				t.Errorf("%s: test calls left", when)
			}
		}
		c.Start(ctx)
		check("one silent", "unsupported untested supported unsupported")
		p.mu.Lock()
		p.fail = ""
		p.mu.Unlock()
		time.Sleep(10 * time.Second)
		check("tested again", "unsupported supported supported unsupported")
		p.mu.Lock()
		p.dead = true
		p.mu.Unlock()
		time.Sleep(10 * time.Second)
		check("server gone", "untested untested untested untested")
		p.mu.Lock()
		p.dead = false
		p.mu.Unlock()
		time.Sleep(10 * time.Second)
		check("server back", "unsupported supported supported unsupported")
	})
}
