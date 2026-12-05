package resolve

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/miekg/dns"
)

type enumDNS map[string][]NAPTR

func (e enumDNS) LookupNAPTR(_ context.Context, name string) ([]NAPTR, error) { return e[name], nil }
func (enumDNS) LookupSRV(context.Context, string, string, string) (string, []*net.SRV, error) {
	return "", nil, nil
}
func (enumDNS) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) { return nil, nil }

// RFC 6116 §2.4, §3.2, §3.4.3; RFC 3402 §3.2; RFC 3403 §4.1.
func TestENUM(t *testing.T) {
	d := enumDNS{
		"5.4.3.2.1.0.0.5.5.5.1.e164.example": {
			{20, 10, "u", "E2U+sip", `!^.*$!sip:other@example.net!`, ""},
			{10, 50, "u", "E2U+tel", `!^.*$!tel:+1!`, ""},                              // not sip
			{10, 40, "", "E2U+sip", "", "next.example"},                                // non-terminal: skipped
			{10, 30, "u", "E2U+voice:tel+sip", `!(^.*$)!sip:\\1@ims.example.net!`, ""}, // presentation form, as from DNS
		},
		"6.4.3.2.1.0.0.5.5.5.1.e164.example": {{10, 10, "u", "E2U+pstn:tel", `!^.*$!tel:+1!`, ""}},
	}
	for number, want := range map[string]string{
		"+15550012345": "sip:+15550012345@ims.example.net",
		"+15550012346": "",
		"+15550012347": "",
	} {
		got, err := ENUM(context.Background(), d, number, "e164.example.")
		if err != nil || got != want {
			t.Errorf("%s: %q %v", number, got, err)
		}
	}
	if _, err := ENUM(context.Background(), d, "5550012345", "e164.example"); err == nil {
		t.Error("local number accepted")
	}
}

func TestSubstitute(t *testing.T) {
	for _, c := range []struct{ expr, aus, want string }{
		{`!^\+1(.*)$!sip:\1@a.example!`, "+15550100", "sip:5550100@a.example"},
		{`#^\+(.*)$#sip:\1@a.example#i`, "+15550100", "sip:15550100@a.example"},
		{`!^\+44(.*)$!sip:\1@a.example!`, "+15550100", ""},
		{`\x\y\`, "+1", ""}, // "\" is not a delimiter
		{`!(!x!`, "+1", ""}, // bad expression
	} {
		got, _ := substitute(c.expr, c.aus)
		if got != c.want {
			t.Errorf("%s: %q", c.expr, got)
		}
	}
	if unescape(`sip:\\1@x\046`) != `sip:\1@x.` {
		t.Error(unescape(`sip:\\1@x\046`))
	}
}

// The Client returns the regexp in DNS presentation form: what ENUM unescapes.
func TestENUMOverDNS(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	rr, err := dns.NewRR(`*.0.0.5.5.5.1.e164.example. 60 IN NAPTR 10 1000 "u" "E2U+sip" "!(^.*$)!sip:\\1@ims.example.net!" .`)
	if err != nil {
		t.Fatal(err)
	}
	h := dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(q)
		a := dns.Copy(rr)
		a.Header().Name = q.Question[0].Name
		m.Answer = []dns.RR{a}
		_ = w.WriteMsg(m)
	})
	s := &dns.Server{PacketConn: pc, Handler: h}
	go func() { _ = s.ActivateAndServe() }()
	defer func() { _ = s.Shutdown() }()
	got, err := ENUM(context.Background(), NewClient(pc.LocalAddr().String(), time.Second), "+15550012345", "e164.example")
	if err != nil || got != "sip:+15550012345@ims.example.net" {
		t.Errorf("%q %v", got, err)
	}
}

func FuzzSubstitute(f *testing.F) {
	f.Add(`!(^.*$)!sip:\1@x!`, "+15550100")
	f.Add(`!^\+1(.*)$!sip:\1@x!i`, "+1")
	f.Fuzz(func(t *testing.T, expr, aus string) {
		substitute(unescape(expr), aus)
	})
}
