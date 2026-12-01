package capture

import (
	"context"
	"testing"
)

// TestCheckFlagsRejects checks contradictory or malformed capture flags stop
// the program before any capture goroutine starts.
func TestCheckFlagsRejects(t *testing.T) {
	const (
		validRatio  = "1:1"
		validSocket = "unix:///tmp/dnstap.sock"
		pcapFile    = "capture.pcap"
		device      = "eth0"
		maxPort     = 65535
	)

	tests := []struct {
		name   string
		config *captureConfig
	}{
		{name: "port above 65535", config: &captureConfig{Port: maxPort + 1, PcapFile: pcapFile, SampleRatio: validRatio}},
		{name: "no input", config: &captureConfig{Port: testDNSPort, SampleRatio: validRatio}},
		{name: "device and pcap file", config: &captureConfig{Port: testDNSPort, DevName: device, PcapFile: pcapFile, SampleRatio: validRatio}},
		{name: "device and dnstap", config: &captureConfig{Port: testDNSPort, DevName: device, DnstapSocket: validSocket, SampleRatio: validRatio}},
		{name: "pcap file and dnstap", config: &captureConfig{Port: testDNSPort, PcapFile: pcapFile, DnstapSocket: validSocket, SampleRatio: validRatio}},
		{name: "dnstap socket without scheme", config: &captureConfig{Port: testDNSPort, DnstapSocket: "/tmp/dnstap.sock", SampleRatio: validRatio}},
		{name: "dnstap socket over udp", config: &captureConfig{Port: testDNSPort, DnstapSocket: "udp://127.0.0.1:6000", SampleRatio: validRatio}},
		{name: "sample ratio without colon", config: &captureConfig{Port: testDNSPort, PcapFile: pcapFile, SampleRatio: "1-100"}},
		{name: "sample ratio with three parts", config: &captureConfig{Port: testDNSPort, PcapFile: pcapFile, SampleRatio: "1:2:3"}},
		{name: "sample ratio not numeric", config: &captureConfig{Port: testDNSPort, PcapFile: pcapFile, SampleRatio: "a:b"}},
		{name: "sample ratio keeps more than it sees", config: &captureConfig{Port: testDNSPort, PcapFile: pcapFile, SampleRatio: "100:1"}},
		{name: "sample ratio empty", config: &captureConfig{Port: testDNSPort, PcapFile: pcapFile}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if !exitsFatally(func() { tt.config.CheckFlagsAndStart(context.Background()) }) {
				t.Error("invalid flags were accepted")
			}
		})
	}
}
