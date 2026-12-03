package codec

import "testing"

func TestNewSessionIDIsUniqueAcrossCalls(t *testing.T) {
	first := NewSessionID("pcscf.example.net")
	second := NewSessionID("pcscf.example.net")
	if first == second {
		t.Fatalf("NewSessionID() collision: %q == %q", first, second)
	}
}

func TestNewSessionIDIncludesOriginHost(t *testing.T) {
	id := NewSessionID("pcscf.example.net")
	if len(id) == 0 || id[:len("pcscf.example.net")] != "pcscf.example.net" {
		t.Fatalf("session ID %q does not start with origin host", id)
	}
}
