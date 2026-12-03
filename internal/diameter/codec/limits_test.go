package codec

import (
	"bytes"
	"testing"
)

// RFC 6733 §3 — End-to-End Identifiers stay unique. The original 8-bit counter
// repeated after 256 requests.
func TestEndToEndDoesNotRepeat(t *testing.T) {
	seen := make(map[uint32]bool)
	for i := 0; i < 100000; i++ {
		id := NextEndToEnd()
		if seen[id] {
			t.Fatalf("identifier %08x repeated after %d requests", id, i)
		}
		seen[id] = true
	}
}

func TestDecodeRefusesOversizedBeforeReadingBody(t *testing.T) {
	r := bytes.NewReader([]byte{1, 0xff, 0xff, 0xff, 1, 2, 3, 4})
	if _, err := DecodeMessage(r, 4096); err == nil {
		t.Fatal("oversized message accepted")
	}
	if r.Len() != 4 {
		t.Fatalf("body was read: %d bytes left, want 4", r.Len())
	}
}
