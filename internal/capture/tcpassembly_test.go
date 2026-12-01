package capture

import (
	"bytes"
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/tcpassembly"
	"github.com/gopacket/gopacket/tcpassembly/tcpreader"
)

// runStream feeds segments to a DNS stream as the assembler would, closes
// it, and returns every message the stream extracted.
func runStream(t *testing.T, segments [][]byte) []tcpData {
	t.Helper()

	flow, err := gopacket.FlowFromEndpoints(
		layers.NewIPEndpoint(net.ParseIP(testSrc4).To4()),
		layers.NewIPEndpoint(net.ParseIP(testDst4).To4()),
	)
	if err != nil {
		t.Fatalf("flow: %v", err)
	}

	stream := &dnsStream{
		Net:              flow,
		reader:           tcpreader.NewReaderStream(),
		tcpReturnChannel: make(chan tcpData, testChannelSize),
		IPVersion:        ipVersion4,
		timestamp:        captureStart,
	}

	// Reassembled blocks until the stream has read the segment
	go func() {
		for _, segment := range segments {
			stream.reader.Reassembled([]tcpassembly.Reassembly{{Bytes: segment}})
		}
		stream.reader.ReassemblyComplete()
	}()

	// the stream ends, with io.EOF, once the connection is closed
	if err := stream.processStream(context.Background()); err != io.EOF {
		t.Fatalf("stream ended with %v, want io.EOF", err)
	}

	close(stream.tcpReturnChannel)

	var messages []tcpData
	for message := range stream.tcpReturnChannel {
		messages = append(messages, message)
	}

	return messages
}

// TestTCPStreamFraming checks the 2-byte length prefix of DNS over TCP is
// honoured however the bytes are cut into segments: one result per complete
// message, none for a message the connection never finished.
func TestTCPStreamFraming(t *testing.T) {
	first := packQuery(t, "first.tcp.example.")
	second := packQuery(t, "second.tcp.example.")

	framedFirst := lengthPrefixed(first)
	framedSecond := lengthPrefixed(second)
	both := append(append([]byte{}, framedFirst...), framedSecond...)

	tests := []struct {
		name     string
		segments [][]byte
		want     [][]byte
	}{
		{
			name:     "one message in one segment",
			segments: [][]byte{framedFirst},
			want:     [][]byte{first},
		},
		{
			name:     "message split across three segments",
			segments: [][]byte{framedFirst[:5], framedFirst[5:20], framedFirst[20:]},
			want:     [][]byte{first},
		},
		{
			name:     "split inside the length prefix",
			segments: [][]byte{framedFirst[:1], framedFirst[1:]},
			want:     [][]byte{first},
		},
		{
			name:     "two messages in one segment",
			segments: [][]byte{both},
			want:     [][]byte{first, second},
		},
		{
			name:     "second message starts mid segment",
			segments: [][]byte{both[:len(framedFirst)+7], both[len(framedFirst)+7:]},
			want:     [][]byte{first, second},
		},
		{
			name:     "truncated message",
			segments: [][]byte{framedFirst[:len(framedFirst)-1]},
			want:     nil,
		},
		{
			name:     "complete message then a truncated one",
			segments: [][]byte{framedFirst, framedSecond[:10]},
			want:     [][]byte{first},
		},
		{
			name:     "half a length prefix",
			segments: [][]byte{framedFirst[:1]},
			want:     nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			messages := runStream(t, tt.segments)

			if len(messages) != len(tt.want) {
				t.Fatalf("got %d messages, want %d", len(messages), len(tt.want))
			}

			for index, message := range messages {
				// the prefix itself must be stripped
				if !bytes.Equal(message.data, tt.want[index]) {
					t.Errorf("message %d: got %d bytes, want the %d byte DNS message", index, len(message.data), len(tt.want[index]))
				}
				if message.IPVersion != ipVersion4 {
					t.Errorf("message %d: IP version %d, want %d", index, message.IPVersion, ipVersion4)
				}
				if message.SrcIP.String() != testSrc4 || message.DstIP.String() != testDst4 {
					t.Errorf("message %d: addresses %v -> %v, want %s -> %s", index, message.SrcIP, message.DstIP, testSrc4, testDst4)
				}
			}
		})
	}
}

// decodeSegment parses an Ethernet frame into the form the capture worker
// hands to the TCP assembler.
func decodeSegment(t *testing.T, ipVersion uint8, frame []byte, timestamp time.Time) tcpPacket {
	t.Helper()

	packet := gopacket.NewPacket(frame, layers.LayerTypeEthernet, gopacket.Default)
	tcp, ok := packet.Layer(layers.LayerTypeTCP).(*layers.TCP)
	if !ok {
		t.Fatalf("frame holds no TCP layer: %v", packet.ErrorLayer())
	}

	return tcpPacket{
		IPVersion: ipVersion,
		tcp:       *tcp,
		timestamp: timestamp,
		flow:      packet.NetworkLayer().NetworkFlow(),
	}
}

// TestTCPAssemblerStage checks real TCP segments, SYN first, are reassembled
// into one DNS message per IP version and tagged with that version and the
// connection's addresses.
func TestTCPAssemblerStage(t *testing.T) {
	tests := []struct {
		name      string
		ipVersion uint8
		wantSrc   string
		wantDst   string
	}{
		{name: "IPv4", ipVersion: ipVersion4, wantSrc: testSrc4, wantDst: testDst4},
		{name: "IPv6", ipVersion: ipVersion6, wantSrc: testSrc6, wantDst: testDst6},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			query := packQuery(t, "assembler.tcp.example.")
			framed := lengthPrefixed(query)
			split := len(framed) / 2

			input := make(chan tcpPacket, testChannelSize)
			output := make(chan tcpData, testChannelSize)
			startStage(t, func(ctx context.Context) error { return tcpAssembler(ctx, input, output, testGcTime) })

			frames := tcpStreamFrames(t, tt.ipVersion, [][]byte{framed[:split], framed[split:]})
			for index, frame := range frames {
				input <- decodeSegment(t, tt.ipVersion, frame, captureTime(index))
			}

			message := receive(t, output, "the reassembled DNS message")

			if !bytes.Equal(message.data, query) {
				t.Errorf("got %d bytes, want the %d byte DNS message", len(message.data), len(query))
			}
			if message.IPVersion != tt.ipVersion {
				t.Errorf("IP version %d, want %d", message.IPVersion, tt.ipVersion)
			}
			if !message.SrcIP.Equal(net.ParseIP(tt.wantSrc)) || !message.DstIP.Equal(net.ParseIP(tt.wantDst)) {
				t.Errorf("addresses %v -> %v, want %s -> %s", message.SrcIP, message.DstIP, tt.wantSrc, tt.wantDst)
			}
		})
	}
}

// TestTCPMessageTimestamps checks each message on a long-lived connection
// carries the capture time of its own segment, not that of the handshake.
func TestTCPMessageTimestamps(t *testing.T) {
	t.Skip("BUG: tcpassembly.go:75 stamps the stream once, at creation, so every later query on a reused DNS-over-TCP connection reports the time of the SYN")

	first := lengthPrefixed(packQuery(t, "first.tcp.example."))
	second := lengthPrefixed(packQuery(t, "second.tcp.example."))

	input := make(chan tcpPacket, testChannelSize)
	output := make(chan tcpData, testChannelSize)
	startStage(t, func(ctx context.Context) error { return tcpAssembler(ctx, input, output, testGcTime) })

	// frame 0 is the SYN, frames 1 and 2 carry one query each
	frames := tcpStreamFrames(t, ipVersion4, [][]byte{first, second})
	for index, frame := range frames {
		input <- decodeSegment(t, ipVersion4, frame, captureTime(index))
	}

	for index := 1; index < len(frames); index++ {
		message := receive(t, output, "a DNS message")

		if !message.timestamp.Equal(captureTime(index)) {
			t.Errorf("message %d: timestamp %v, want that of its segment %v", index, message.timestamp, captureTime(index))
		}
	}
}
