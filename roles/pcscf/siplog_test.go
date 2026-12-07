package pcscf

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"vectorcore-ims/internal/sip"
	"vectorcore-ims/internal/siplog"
	"vectorcore-ims/internal/transport"
)

type nothing struct{}

func (nothing) HandleSIP(transport.Source, *sip.Message)       {}
func (nothing) HandleTruncated(transport.Source, *sip.Message) {}
func (nothing) Send(transport.Dest, []byte, func(error))       {}

// pcap: testdata/pcaps/volte-iphone-mo-remote-bye.pcap frames 5 (challenge) and 7 (answer)
func TestLogHidesSecretsAndIdentities(t *testing.T) {
	msgs, _, _ := load(t, "volte-iphone-mo-remote-bye.pcap")
	for _, trace := range []bool{false, true} {
		var b bytes.Buffer
		l := &siplog.SIPLog{Log: slog.New(slog.NewJSONHandler(&b, nil)), Next: nothing{}, Out: nothing{}}
		l.Trace.Store(trace)
		for _, i := range []int{4, 6} {
			l.HandleSIP(transport.Source{Network: "udp", Remote: phone}, msgs[i])
			l.Send(transport.Dest{Network: "udp", Addr: phone}, msgs[i].Bytes(), nil)
		}
		out := b.String()
		if strings.Count(out, "\n") != 4 {
			t.Errorf("%d lines", strings.Count(out, "\n"))
		}
		for _, secret := range []string{"323d10441c04801c8e65ca0728d7bb0b", "2f232c5987763fcabe88fa030100e525", "1743448e2d6a72f2fe329e005349185a"} {
			if strings.Contains(out, secret) {
				t.Errorf("trace=%v: secret in the log", trace)
			}
		}
		if strings.Contains(out, "000000007666793") != trace {
			t.Errorf("trace=%v: identities", trace)
		}
	}
}
