package multipart

import (
	"bytes"
	"strings"
	"testing"
)

// An INVITE body with a session description and a location object, the
// example of RFC 5621 §4.1 (shape as in RFC 6442 §5.1, PIDF-LO shortened).
const (
	ct      = `multipart/mixed; boundary=boundary1`
	sdpPart = "v=0\r\no=- 1 1 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\nm=audio 4000 RTP/AVP 0\r\n"
	pidf    = "<?xml version=\"1.0\"?>\r\n<presence xmlns=\"urn:ietf:params:xml:ns:pidf\" entity=\"pres:a@example.com\"/>\r\n"
	mixed   = "--boundary1\r\n" +
		"Content-Type: application/sdp\r\n\r\n" + sdpPart +
		"\r\n--boundary1\r\n" +
		"Content-Type: application/pidf+xml\r\n" +
		"Content-ID: <target123@example.com>\r\n\r\n" + pidf +
		"\r\n--boundary1--\r\n"
)

func TestParse(t *testing.T) {
	b, err := Parse(ct, []byte(mixed))
	if err != nil {
		t.Fatal(err)
	}
	if b.Subtype != "mixed" || len(b.Parts) != 2 {
		t.Fatalf("%s, %d parts", b.Subtype, len(b.Parts))
	}
	if b.Parts[0].ContentType() != "application/sdp" || string(b.Parts[0].Content) != sdpPart {
		t.Errorf("part 0: %q %q", b.Parts[0].ContentType(), b.Parts[0].Content)
	}
	if b.Parts[1].ContentType() != "application/pidf+xml" || string(b.Parts[1].Content) != pidf ||
		b.Parts[1].Header["content-id"] != "<target123@example.com>" {
		t.Errorf("part 1: %q", b.Parts[1].Content)
	}
}

func TestReplaceKeepsTheRest(t *testing.T) {
	b, _ := Parse(ct, []byte(mixed))
	newSDP := strings.Replace(sdpPart, "192.0.2.1", "198.51.100.7", -1)
	out := string(b.Replace(0, []byte(newSDP)))
	if out != strings.Replace(mixed, sdpPart, newSDP, 1) {
		t.Errorf("got:\n%s", out)
	}
	if string(b.Replace(0, b.Parts[0].Content)) != mixed {
		t.Error("same content does not give the same body")
	}
}

// SetHeader replaces every field of the name (folded lines too), keeps every
// other byte, and the result parses with the new value.
func TestSetHeader(t *testing.T) {
	b, _ := Parse(ct, []byte(mixed))
	out := string(b.SetHeader(1, "Content-Disposition", "render;handling=optional"))
	want := strings.Replace(mixed, "Content-ID: <target123@example.com>\r\n\r\n",
		"Content-ID: <target123@example.com>\r\nContent-Disposition: render;handling=optional\r\n\r\n", 1)
	if out != want {
		t.Errorf("got:\n%q", out)
	}
	folded := strings.Replace(mixed, "Content-ID:", "content-disposition: render;\r\n handling=required\r\nContent-ID:", 1)
	b, _ = Parse(ct, []byte(folded))
	if got := string(b.SetHeader(1, "Content-Disposition", "x")); got != strings.Replace(want, "render;handling=optional", "x", 1) {
		t.Errorf("folded:\n%q", got)
	}
	bare := "--boundary1\r\n\r\nplain\r\n--boundary1--"
	b, _ = Parse(ct, []byte(bare))
	out = string(b.SetHeader(0, "Content-Type", "text/plain"))
	if out != "--boundary1\r\nContent-Type: text/plain\r\n\r\nplain\r\n--boundary1--" {
		t.Errorf("no headers: %q", out)
	}
	if p, err := Parse(ct, []byte(out)); err != nil || string(p.Parts[0].Content) != "plain" || p.Parts[0].ContentType() != "text/plain" {
		t.Errorf("does not parse: %v", err)
	}
}

func TestParseForms(t *testing.T) {
	for name, c := range map[string]struct {
		ct, body string
		parts    int
	}{
		"preamble and epilogue": {ct, "ignored text\r\n" + mixed + "epilogue", 2},
		"quoted boundary":       {`multipart/mixed;boundary="a b:c"`, "--a b:c\r\n\r\nx\r\n--a b:c--", 1},
		"padding after delim":   {ct, "--boundary1  \r\n\r\nx\r\n--boundary1\t\r\n\r\ny\r\n--boundary1--", 2},
		"no headers":            {ct, "--boundary1\r\n\r\nplain\r\n--boundary1--", 1},
		"folded header":         {ct, "--boundary1\r\nContent-Type: application/sdp;\r\n x=1\r\n\r\nv=0\r\n--boundary1--", 1},
		"unknown subtype":       {"multipart/foo; boundary=b", "--b\r\n\r\nx\r\n--b--", 1},
	} {
		b, err := Parse(c.ct, []byte(c.body))
		if err != nil || len(b.Parts) != c.parts {
			t.Errorf("%s: %v %v", name, err, b)
		}
	}
	b, _ := Parse(ct, []byte("--boundary1\r\nContent-Type: application/sdp;\r\n x=1\r\n\r\nv=0\r\n--boundary1--"))
	if b.Parts[0].ContentType() != "application/sdp" {
		t.Errorf("folded: %q", b.Parts[0].Header["content-type"])
	}
	if p, _ := Parse(ct, []byte("--boundary1\r\n\r\nx\r\n--boundary1--")); p.Parts[0].ContentType() != "text/plain" {
		t.Error("RFC 2045 §5.2 default")
	}
}

func TestParseRefuses(t *testing.T) {
	for name, c := range map[string]struct{ ct, body string }{
		"not multipart":     {"application/sdp", mixed},
		"no boundary":       {"multipart/mixed", mixed},
		"boundary space":    {`multipart/mixed; boundary="ab "`, "--ab \r\n\r\nx\r\n--ab --"},
		"boundary too long": {"multipart/mixed; boundary=" + strings.Repeat("a", 71), ""},
		"bad boundary char": {`multipart/mixed; boundary="a*b"`, "--a*b\r\n\r\nx\r\n--a*b--"},
		"no delimiter":      {ct, "just text"},
		"not closed":        {ct, "--boundary1\r\n\r\nx\r\n"},
		"no parts":          {ct, "--boundary1--"},
		"LF only":           {ct, strings.Replace(mixed, "\r\n", "\n", -1)},
		"bad header":        {ct, "--boundary1\r\nno colon here\r\n\r\nx\r\n--boundary1--"},
	} {
		if _, err := Parse(c.ct, []byte(c.body)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func FuzzParse(f *testing.F) {
	f.Add(ct, []byte(mixed))
	f.Add(`multipart/mixed;boundary="a b"`, []byte("x\r\n--a b \r\n\r\n\r\n--a b--"))
	f.Add(ct, []byte("--boundary1\r\nA: b\r\n c\r\n\r\n--boundary1--"))
	f.Fuzz(func(t *testing.T, ct string, body []byte) {
		b, err := Parse(ct, body)
		if err != nil {
			return
		}
		for i, p := range b.Parts {
			_ = p.ContentType()
			_ = p.Disposition()
			if !bytes.Equal(b.Replace(i, p.Content), body) {
				t.Fatalf("part %d: same content changes the body", i)
			}
			// New content without the delimiter reads back as written.
			out := b.Replace(i, []byte("new"))
			again, err := Parse(ct, out)
			if err != nil || len(again.Parts) != len(b.Parts) || string(again.Parts[i].Content) != "new" {
				t.Fatalf("part %d: after Replace: %v", i, err)
			}
			// A header field set reads back, with the content unchanged.
			out = b.SetHeader(i, "Content-Disposition", "render;handling=optional")
			again, err = Parse(ct, out)
			if err != nil || len(again.Parts) != len(b.Parts) || !bytes.Equal(again.Parts[i].Content, p.Content) ||
				again.Parts[i].Header["content-disposition"] != "render;handling=optional" {
				t.Fatalf("part %d: after SetHeader: %v %q", i, err, out)
			}
		}
	})
}
