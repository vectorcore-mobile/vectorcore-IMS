package sip

import "testing"

func TestSessionExpires(t *testing.T) {
	for _, c := range []struct {
		in        string
		ok        bool
		secs      uint32
		refresher string
	}{
		{"1800", true, 1800, ""},
		{"1800;refresher=uac", true, 1800, "uac"},
		{"1800 ; Refresher = UAS ;x=\"a;b\"", true, 1800, "uas"},
		{"90;foo", true, 90, ""},
		{"1800;refresher=both", false, 0, ""},
		{"", false, 0, ""},
		{"-5", false, 0, ""},
		{"18 00", false, 0, ""},
		{"4294967296", false, 0, ""},
		{"1800;", false, 0, ""},
	} {
		s, err := ParseSessionExpires(c.in)
		if (err == nil) != c.ok || s.Seconds != c.secs || s.Refresher != c.refresher {
			t.Errorf("%q: %+v %v", c.in, s, err)
		}
	}
	s, _ := ParseSessionExpires("1800;refresher=uac;x=1")
	s.Seconds = 600
	if s.String() != "600;refresher=uac;x=1" {
		t.Error(s.String())
	}
	m, err := ParseDatagram([]byte("SIP/2.0 200 OK\r\nx: 1800;refresher=uas\r\nl: 0\r\n\r\n"))
	if err != nil || m.Get("Session-Expires") != "1800;refresher=uas" {
		t.Errorf("compact form: %v", err)
	}
	if n, err := ParseMinSE("120;x"); err != nil || n != 120 {
		t.Errorf("Min-SE: %d %v", n, err)
	}
}

func FuzzSessionExpires(f *testing.F) {
	for _, s := range []string{"1800", "1800;refresher=uac", "90 ; refresher=UAS;a=\"b;c\"", "1;x"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, v string) {
		s, err := ParseSessionExpires(v)
		if err != nil {
			return
		}
		again, err := ParseSessionExpires(s.String())
		if err != nil || again != s {
			t.Fatalf("%q -> %q -> %+v %v", v, s.String(), again, err)
		}
		ParseMinSE(v)
	})
}
