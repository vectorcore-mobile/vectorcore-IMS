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
		"OPTIONS sip:a SIP/2.0\r\nl: 5\r\n\r\nabc":             ErrIncomplete,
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
		for _, h := range m.Headers {
			if h.Name == "" {
				t.Fatal("empty header name")
			}
		}
	})
}
