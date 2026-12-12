package sip

import (
	"reflect"
	"testing"
)

// RFC 3261 §19.1.1 — header fields in a URI, "body" among them; §25.1 escaping.
func TestURIHeaderFields(t *testing.T) {
	u, err := ParseURI("sip:psap.example.net;lr?Geolocation-Routing=yes&Geolocation=%3Ccid:a%40b%3E&body=x%0D%0Ay%26z%3D1+2")
	if err != nil {
		t.Fatal(err)
	}
	got, err := u.HeaderFields()
	want := []URIHeader{{"Geolocation-Routing", "yes"}, {"Geolocation", "<cid:a@b>"}, {"body", "x\r\ny&z=1+2"}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("%v %q", err, got)
	}
	u.SetHeaderFields(want)
	v, err := ParseURI(u.String())
	if err != nil {
		t.Fatal(err)
	}
	if again, _ := v.HeaderFields(); !reflect.DeepEqual(again, want) {
		t.Errorf("round trip %q -> %q", u.String(), again)
	}
	for _, bad := range []string{"sip:h?x", "sip:h?=y", "sip:h?a=%zz"} {
		u, err := ParseURI(bad)
		if err != nil {
			continue
		}
		if _, err := u.HeaderFields(); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}

func FuzzURIHeaderFields(f *testing.F) {
	f.Add("x=y&body=%3Cpidf%3E", "multipart/mixed;boundary=b1")
	f.Fuzz(func(t *testing.T, raw, value string) {
		u := URI{Scheme: "sip", Host: "h", Headers: raw}
		_, _ = u.HeaderFields()
		u.SetHeaderFields([]URIHeader{{"body", value}, {"Content-Type", value}})
		got, err := u.HeaderFields()
		if err != nil || len(got) != 2 || got[0].Value != value || got[1].Value != value {
			t.Fatalf("%q: %v %q", value, err, got)
		}
		v, err := ParseURI(u.String())
		if err != nil || v.Headers != u.Headers {
			t.Fatalf("%q: %v", u.String(), err)
		}
	})
}
