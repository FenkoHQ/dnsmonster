package capture

import (
	"bytes"
	"testing"

	"github.com/gopacket/gopacket/layers"
)

// The fragment header is read by hand, so check each field against a header
// with known bits, and that a short one is refused instead of read past.
func TestDecodeIPv6Fragment(t *testing.T) {
	// next header UDP, offset 185 (0x05c8 >> 3), more fragments, id 0xdeadbeef
	header := []byte{17, 0, 0x05, 0xc9, 0xde, 0xad, 0xbe, 0xef}
	body := []byte("payload")

	frag, err := decodeIPv6Fragment(append(append([]byte{}, header...), body...))
	if err != nil {
		t.Fatalf("decodeIPv6Fragment: %v", err)
	}

	if frag.NextHeader != layers.IPProtocolUDP {
		t.Errorf("next header = %v, want UDP", frag.NextHeader)
	}
	if frag.FragmentOffset != 185 || !frag.MoreFragments {
		t.Errorf("offset = %d, more fragments = %v, want 185 and true", frag.FragmentOffset, frag.MoreFragments)
	}
	if frag.Identification != 0xdeadbeef {
		t.Errorf("identification = %#x, want 0xdeadbeef", frag.Identification)
	}
	if !bytes.Equal(frag.Contents, header) || !bytes.Equal(frag.Payload, body) {
		t.Errorf("contents = %x, payload = %q", frag.Contents, frag.Payload)
	}

	if _, err := decodeIPv6Fragment(header[:ipv6FragHeaderLen-1]); err == nil {
		t.Error("a truncated fragment header must be refused")
	}
}
