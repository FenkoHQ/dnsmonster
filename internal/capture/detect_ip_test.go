package capture

import (
	"bytes"
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

// TestDetectIPFamily checks the version nibble of the first byte selects the
// next decoder, and that anything else is an error instead of a guess.
func TestDetectIPFamily(t *testing.T) {
	tests := []struct {
		name      string
		data      []byte
		wantNext  gopacket.LayerType
		wantError bool
	}{
		{name: "IPv4 packet", data: udpPacket(t, ipVersion4, testDNSPort, packQuery(t, "detect.example.")), wantNext: layers.LayerTypeIPv4},
		{name: "IPv6 packet", data: udpPacket(t, ipVersion6, testDNSPort, packQuery(t, "detect.example.")), wantNext: layers.LayerTypeIPv6},
		{name: "IPv4 nibble alone", data: []byte{0x45}, wantNext: layers.LayerTypeIPv4},
		{name: "IPv6 nibble alone", data: []byte{0x60}, wantNext: layers.LayerTypeIPv6},
		{name: "empty", data: []byte{}, wantError: true},
		{name: "version 0", data: []byte{0x05, 0x00}, wantError: true},
		{name: "version 5", data: []byte{0x50, 0x00}, wantError: true},
		{name: "Ethernet broadcast", data: []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, wantError: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var detector detectIP

			err := detector.DecodeFromBytes(tt.data, gopacket.NilDecodeFeedback)
			if tt.wantError {
				if err == nil {
					t.Error("got no error, want one")
				}
				return
			}
			if err != nil {
				t.Fatalf("decode: %v", err)
			}

			if got := detector.NextLayerType(); got != tt.wantNext {
				t.Errorf("next layer %v, want %v", got, tt.wantNext)
			}

			// the IP decoder needs the whole packet, header byte included
			if !bytes.Equal(detector.LayerPayload(), tt.data) {
				t.Errorf("payload is %d bytes, want all %d", len(detector.LayerPayload()), len(tt.data))
			}
		})
	}
}

// TestDetectIPLayerType checks the detector answers for its own layer type,
// which is what lets a decoding parser start from it.
func TestDetectIPLayerType(t *testing.T) {
	var detector detectIP

	if got := detector.LayerType(); got != layerTypeDetectIP {
		t.Errorf("layer type %v, want %v", got, layerTypeDetectIP)
	}
	if !detector.CanDecode().Contains(layerTypeDetectIP) {
		t.Errorf("detector cannot decode its own layer type %v", layerTypeDetectIP)
	}
	if detector.CanDecode().Contains(layers.LayerTypeEthernet) {
		t.Error("detector claims to decode Ethernet")
	}
}

// TestDetectIPInParser checks a parser starting at the detector walks a raw
// IP packet down to its transport layer, for both families.
func TestDetectIPInParser(t *testing.T) {
	tests := []struct {
		name      string
		ipVersion uint8
		want      []gopacket.LayerType
	}{
		{name: "IPv4", ipVersion: ipVersion4, want: []gopacket.LayerType{layerTypeDetectIP, layers.LayerTypeIPv4, layers.LayerTypeUDP}},
		{name: "IPv6", ipVersion: ipVersion6, want: []gopacket.LayerType{layerTypeDetectIP, layers.LayerTypeIPv6, layers.LayerTypeUDP}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var (
				detector detectIP
				ip4      layers.IPv4
				ip6      layers.IPv6
				udp      layers.UDP
			)

			parser := gopacket.NewDecodingLayerParser(layerTypeDetectIP, &detector, &ip4, &ip6, &udp)
			parser.IgnoreUnsupported = true

			var found []gopacket.LayerType
			packet := udpPacket(t, tt.ipVersion, testDNSPort, packQuery(t, "parser.example."))
			if err := parser.DecodeLayers(packet, &found); err != nil {
				t.Fatalf("decode: %v", err)
			}

			if len(found) != len(tt.want) {
				t.Fatalf("decoded layers %v, want %v", found, tt.want)
			}
			for index, layerType := range tt.want {
				if found[index] != layerType {
					t.Errorf("layer %d is %v, want %v", index, found[index], layerType)
				}
			}

			if udp.DstPort != testDNSPort {
				t.Errorf("UDP destination port %d, want %d", udp.DstPort, testDNSPort)
			}
		})
	}
}
