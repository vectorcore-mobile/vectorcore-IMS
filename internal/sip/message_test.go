package sip

import (
	"errors"
	"testing"
)

const register = "REGISTER sip:ims.example.net SIP/2.0\r\nv: SIP/2.0/UDP 192.0.2.1\r\nSupported: path,\r\n  sec-agree\r\ni: abc\r\nl: 2\r\n\r\nhiEXTRA"

func TestParseDatagram(t *testing.T) {
	m, err := ParseDatagram([]byte("\r\n" + register))
	if err != nil {
		t.Fatal(err)
	}
	if m.Method != "REGISTER" || m.Get("call-id") != "abc" || m.Get("Via") == "" ||
		m.Get("Supported") != "path, sec-agree" || string(m.Body) != "hi" {
		t.Fatalf("%+v", m)
	}
	m, err = ParseDatagram([]byte("SIP/2.0 200 \r\nTo: x\r\n\r\nall"))
	if err != nil || m.StatusCode != 200 || string(m.Body) != "all" {
		t.Fatalf("%+v %v", m, err)
	}
}

func TestParseErrors(t *testing.T) {
	for in, want := range map[string]error{
		"OPTIONS sip:a SIP/2.0\r\n":                            ErrIncomplete,
		"OPTIONS sip:a SIP/2.0\r\nl: 5\r\n\r\nabc":             ErrTruncated,
		"OPTIONS sip:a SIP/2.0\r\nl: 1\r\nl: 2\r\n\r\nabc":     ErrContentLength,
		"OPTIONS sip:a SIP/2.0\r\nl: +1\r\n\r\nabc":            ErrContentLength,
		"OPTIONS sip:a HTTP/1.1\r\n\r\n":                       ErrStartLine,
		"SIP/2.0 99 Low\r\n\r\n":                               ErrStartLine,
		"OPTIONS sip:a SIP/2.0\r\n folded\r\n\r\n":             ErrHeader,
		"OPTIONS sip:a SIP/2.0\r\nNo Colon\r\n\r\n":            ErrHeader,
		"OPTIONS sip:a SIP/2.0\r\nA: b\nInjected: yes\r\n\r\n": ErrHeader,
	} {
		if _, err := ParseDatagram([]byte(in)); !errors.Is(err, want) {
			t.Errorf("%q: %v, want %v", in, err, want)
		}
	}
	if _, _, err := ParseHead([]byte("OPTIONS sip:a SIP/2.0\r\nTo: x\r\n\r\n")); !errors.Is(err, ErrNoLength) {
		t.Errorf("stream without length: %v", err)
	}
}

func FuzzParse(f *testing.F) {
	f.Add([]byte(register))
	f.Add([]byte("SIP/2.0 401 Unauthorized\r\nl:0\r\n\r\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		m, err := ParseDatagram(b)
		if err != nil {
			return
		}
		if m.IsRequest() == (m.StatusCode != 0) {
			t.Fatal("message is neither or both request and response")
		}
		// Serialising and parsing again must give the same message.
		again, err := ParseDatagram(m.Bytes())
		if err != nil {
			t.Fatalf("own output refused: %v\n%q", err, m.Bytes())
		}
		if string(again.Bytes()) != string(m.Bytes()) {
			t.Fatal("message changed when written again")
		}
		_, _ = m.TopVia()
		_, _, _ = m.CSeq()
		_, _ = m.List("Route")
		for _, h := range m.Headers {
			if h.Name == "" {
				t.Fatal("empty header name")
			}
		}
	})
}

func FuzzURI(f *testing.F) {
	for _, s := range []string{"sip:a;b@h:5060;lr?x=y", "tel:+1;phone-context=x", "sips:[2001:db8::1]:5061", "sip:h;a=\"x\""} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		u, err := ParseURI(s)
		if err != nil {
			return
		}
		v, err := ParseURI(u.String())
		if err != nil || v.String() != u.String() {
			t.Fatalf("%q -> %q -> %q %v", s, u, v, err)
		}
	})
}

func FuzzVia(f *testing.F) {
	f.Add("SIP / 2.0 / UDP h:5060;branch=z9hG4bK1;rport")
	f.Add("SIP/2.0/TCP [2001:db8::1];x=\"a;b\"")
	f.Fuzz(func(t *testing.T, s string) {
		u, err := ParseVia(s)
		if err != nil {
			return
		}
		v, err := ParseVia(u.String())
		if err != nil || v.String() != u.String() {
			t.Fatalf("%q -> %q -> %q %v", s, u, v, err)
		}
	})
}

func FuzzNameAddr(f *testing.F) {
	f.Add("\"a <b>\" <sip:a@b;lr>;tag=1")
	f.Add("sip:a@b;tag=1")
	f.Fuzz(func(t *testing.T, s string) {
		u, err := ParseNameAddr(s)
		if err != nil {
			return
		}
		v, err := ParseNameAddr(u.String())
		if err != nil || v.String() != u.String() {
			t.Fatalf("%q -> %q -> %q %v", s, u, v, err)
		}
	})
}

func TestURIParts(t *testing.T) {
	u, err := ParseURI("SIP:u;x=1@[2001:db8::1]:5070;lr;transport=tcp?h=v")
	if err != nil || u.Scheme != "sip" || u.User != "u;x=1" || u.Host != "2001:db8::1" || u.Port != 5070 || u.Headers != "h=v" {
		t.Fatalf("%+v %v", u, err)
	}
	if _, ok := u.Params.Get("LR"); !ok {
		t.Fatal("lr not found")
	}
	for _, bad := range []string{"", "sip:", "sip:@h", "sip:h:0", "sip:h:70000", "sip:h;;x", "sip:a b", "sip:[1.2.3.4]", "1a:b"} {
		if _, err := ParseURI(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestHeaderEditing(t *testing.T) {
	m, err := ParseDatagram([]byte("INVITE sip:a SIP/2.0\r\nVia: SIP/2.0/UDP a;branch=z9hG4bK1, SIP/2.0/UDP b\r\nVia: SIP/2.0/TCP c\r\nRoute: <sip:x;lr>,\"q,\" <sip:y>\r\nTo: <sip:t>\r\nCSeq: 7 INVITE\r\n\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	m.Prepend("Via", "SIP/2.0/UDP new")
	if l, _ := m.List("via"); len(l) != 4 || l[0] != "SIP/2.0/UDP new" || l[2] != "SIP/2.0/UDP b" {
		t.Fatal(l)
	}
	m.SetTopVia(nil)
	if v, _ := m.TopVia(); v.Host != "a" || v.SentBy() != "a:5060" {
		t.Fatal(v)
	}
	if l, _ := m.List("Route"); len(l) != 2 {
		t.Fatal(l)
	}
	if n, method, err := m.CSeq(); n != 7 || method != "INVITE" || err != nil {
		t.Fatal(n, method, err)
	}
	if r := NewResponse(m, 100, "x"); r.Get("To") != "<sip:t>" {
		t.Fatal("100 got a To tag")
	}
	if r := NewResponse(m, 400, "x"); r.Get("To") != "<sip:t>;tag=x" || r.Count("Via") != 3 {
		t.Fatalf("%+v", r)
	}
}
