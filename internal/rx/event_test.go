package rx

import (
	"context"
	"log/slog"
	"net/netip"
	"testing"
	"time"

	"vectorcore-ims/internal/diameter/codec"
)

type codeServer struct {
	code uint32
	got  []*codec.Message
}

func (s *codeServer) Request(_ context.Context, m *codec.Message) (*codec.Message, error) {
	s.got = append(s.got, m)
	return codec.NewAnswer(m).Add(u32(codec.CodeResultCode, 0, s.code)).Build(), nil
}

func specific(m *codec.Message) (out []uint32) {
	for _, a := range m.FindAVPs(avpSpecificAction, gpp) {
		v, _ := a.Uint32()
		out = append(out, v)
	}
	return
}

// TS 29.214 §5.3.13, §5.4.1 — events and the Rel8 feature go in the first request
// only; one that got no success is not the first yet.
func TestEventsInFirstRequest(t *testing.T) {
	c, err := New(Config{LocalFQDN: "af", LocalRealm: "r", DestinationRealm: "epc", AnswerTimeout: time.Second}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	f := &codeServer{code: 3002}
	c.Attach(f)
	s := c.NewSession(nil)
	r := Request{UE: netip.MustParseAddr("198.18.0.1"), Events: []uint32{ReleaseOfBearer, FailedResources}}
	_ = s.Authorize(r)
	f.code = 2001
	if err := s.Authorize(r); err != nil {
		t.Fatal(err)
	}
	r.AppID = "changed"
	if err := s.Authorize(r); err != nil {
		t.Fatal(err)
	}
	if len(f.got) != 3 {
		t.Fatal(len(f.got))
	}
	for i, m := range f.got {
		n, feat := len(specific(m)), supported(m, featureListBase)
		if i < 2 && (n != 2 || feat != featureRel8) || i == 2 && (n != 0 || feat != 0) {
			t.Errorf("request %d: %d actions, features %d", i, n, feat)
		}
		if a := m.FindAVP(avpSupportedFeat, gpp); a != nil && a.Flags&codec.FlagMandatory != 0 {
			t.Error("Supported-Features has M")
		}
	}
}

func TestReadEvent(t *testing.T) {
	m := codec.NewRequest(cmdRA, AppID).Add(u32(avpSpecificAction, gpp, FailedResources),
		group(avpFlows, gpp, []*codec.AVP{u32(avpMediaNumber, gpp, 2), u32(avpFlowNumber, gpp, 1), u32(avpMediaStatus, gpp, RulesActive)}),
		group(avpFlows, gpp, []*codec.AVP{u32(avpMediaNumber, gpp, 3)}),
		group(avpFlows, gpp, []*codec.AVP{u32(avpFlowNumber, gpp, 1)})).Build()
	e := readEvent(m)
	if len(e.Actions) != 1 || e.Actions[0] != 9 || len(e.Flows) != 2 || e.Flows[0].Media != 2 || len(e.Flows[0].Numbers) != 1 ||
		e.Flows[0].Status == nil || *e.Flows[0].Status != RulesActive || e.Flows[1].Media != 3 || e.Flows[1].Status != nil {
		t.Errorf("%+v", e)
	}
}

func FuzzReadEvent(f *testing.F) {
	b, _ := codec.Encode(u32(avpMediaNumber, gpp, 2))
	f.Add(b)
	f.Fuzz(func(t *testing.T, b []byte) {
		readEvent(codec.NewRequest(cmdRA, AppID).Add(codec.NewOctetString(avpFlows, gpp, codec.FlagMandatory, b),
			codec.NewOctetString(avpSpecificAction, gpp, codec.FlagMandatory, b)).Build())
	})
}
