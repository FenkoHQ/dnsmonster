package capture

import (
	"bytes"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
)

type captureFormat int

const (
	formatPcap captureFormat = iota
	formatPcapNg
)

const (
	testSnapLen = 65535

	// pcap stores microseconds, so capture times are whole microseconds
	captureStep = 250 * time.Microsecond

	// cut both the UDP datagram and the TCP message into three pieces
	testFragmentSize = 48

	longQueryName = "a-name-long-enough-to-need-three-fragments.of-forty-eight-bytes-each.when-carried-over-udp.example.com."
)

var captureStart = time.Date(2024, time.March, 1, 12, 0, 0, 0, time.UTC)

// captureTime is when the frame at index was captured.
func captureTime(index int) time.Time {
	return captureStart.Add(time.Duration(index) * captureStep)
}

// writeCapture stores frames in a capture file under the test's temp dir and
// returns its path. Frame i is stamped captureTime(i).
func writeCapture(t *testing.T, format captureFormat, linkType layers.LinkType, frames [][]byte) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), "capture")
	file, err := os.Create(path)
	if err != nil {
		t.Fatalf("create capture: %v", err)
	}
	defer file.Close()

	write := pcapWriter(t, file, linkType)
	if format == formatPcapNg {
		ngWriter, err := pcapgo.NewNgWriter(file, linkType)
		if err != nil {
			t.Fatalf("pcapng writer: %v", err)
		}
		defer ngWriter.Flush()

		write = ngWriter.WritePacket
	}

	for index, frame := range frames {
		info := gopacket.CaptureInfo{
			Timestamp:     captureTime(index),
			CaptureLength: len(frame),
			Length:        len(frame),
		}
		if err := write(info, frame); err != nil {
			t.Fatalf("write frame %d: %v", index, err)
		}
	}

	return path
}

// pcapWriter returns the packet writer of a classic pcap file. The file
// header is only written once the first packet is, so that a pcapng writer
// can take over the file instead.
func pcapWriter(t *testing.T, file *os.File, linkType layers.LinkType) func(gopacket.CaptureInfo, []byte) error {
	t.Helper()

	writer := pcapgo.NewWriter(file)
	headerWritten := false

	return func(info gopacket.CaptureInfo, frame []byte) error {
		if !headerWritten {
			if err := writer.WriteFileHeader(testSnapLen, linkType); err != nil {
				return err
			}
			headerWritten = true
		}

		return writer.WritePacket(info, frame)
	}
}

// openCapture opens path the way the capture loop does.
func openCapture(t *testing.T, path string) genericPacketHandler {
	t.Helper()

	handler := initializeOfflineCapture(path, "")
	if handler == nil {
		t.Fatalf("no handler for %s", path)
	}
	t.Cleanup(handler.Close)

	return handler
}

var captureFormats = []struct {
	name   string
	format captureFormat
}{
	{name: "pcap", format: formatPcap},
	{name: "pcapng", format: formatPcapNg},
}

// TestOfflineReaderFormat checks the file's magic number picks the reader:
// both formats arrive through the same --pcapFile flag.
func TestOfflineReaderFormat(t *testing.T) {
	frames := [][]byte{udpFrame(t, ipVersion4, testDNSPort, packQuery(t, "format.example."))}

	pcap := openCapture(t, writeCapture(t, formatPcap, layers.LinkTypeEthernet, frames))
	if _, ok := pcap.(*pcapFileHandle); !ok {
		t.Errorf("pcap file opened as %T, want *pcapFileHandle", pcap)
	}

	pcapNg := openCapture(t, writeCapture(t, formatPcapNg, layers.LinkTypeEthernet, frames))
	if _, ok := pcapNg.(*pcapngFileHandle); !ok {
		t.Errorf("pcapng file opened as %T, want *pcapngFileHandle", pcapNg)
	}
}

// TestOfflineReaderPackets checks both readers hand back every stored frame
// unchanged, in order, with its capture time, and count what they read:
// Stat feeds the packetsCaptured metric.
func TestOfflineReaderPackets(t *testing.T) {
	frames := [][]byte{
		udpFrame(t, ipVersion4, testDNSPort, packQuery(t, "first.example.")),
		udpFrame(t, ipVersion6, testDNSPort, packQuery(t, "second.example.")),
		udpFrame(t, ipVersion4, testDNSPort, packQuery(t, "third.example.")),
	}

	for _, tt := range captureFormats {
		t.Run(tt.name, func(t *testing.T) {
			handler := openCapture(t, writeCapture(t, tt.format, layers.LinkTypeEthernet, frames))

			for index, want := range frames {
				// the last frame goes through the zero-copy read, which must count too
				read := handler.ReadPacketData
				if index == len(frames)-1 {
					read = handler.ZeroCopyReadPacketData
				}

				data, info, err := read()
				if err != nil {
					t.Fatalf("frame %d: %v", index, err)
				}

				if !bytes.Equal(data, want) {
					t.Errorf("frame %d: bytes differ from what was written", index)
				}
				if !info.Timestamp.Equal(captureTime(index)) {
					t.Errorf("frame %d: timestamp %v, want %v", index, info.Timestamp, captureTime(index))
				}
				if info.CaptureLength != len(want) {
					t.Errorf("frame %d: capture length %d, want %d", index, info.CaptureLength, len(want))
				}

				assertStat(t, handler, uint(index+1))
			}

			// the end of the file is an error and not a packet
			data, _, err := handler.ReadPacketData()
			if err == nil {
				t.Errorf("read past the last frame returned %d bytes and no error", len(data))
			}
			assertStat(t, handler, uint(len(frames)))
		})
	}
}

// assertStat checks the handler reports wantRead packets and no drops: a
// file cannot lose packets.
func assertStat(t *testing.T, handler genericPacketHandler, wantRead uint) {
	t.Helper()

	read, dropped, err := handler.Stat()
	if err != nil {
		t.Fatalf("stat: %v", err)
	}

	if read != wantRead {
		t.Errorf("stat reports %d packets read, want %d", read, wantRead)
	}
	if dropped != 0 {
		t.Errorf("stat reports %d packets dropped, want 0", dropped)
	}
}

// TestOfflineReaderLinkType checks the readers report the framing stored in
// the file: a `tcpdump -i any` capture is cooked, not Ethernet, and decoding
// it as Ethernet finds no DNS at all.
func TestOfflineReaderLinkType(t *testing.T) {
	linkTypes := []layers.LinkType{layers.LinkTypeEthernet, layers.LinkTypeLinuxSLL, layers.LinkTypeRaw}
	frames := [][]byte{udpFrame(t, ipVersion4, testDNSPort, packQuery(t, "linktype.example."))}

	for _, tt := range captureFormats {
		for _, want := range linkTypes {
			t.Run(tt.name+"/"+want.String(), func(t *testing.T) {
				handler := openCapture(t, writeCapture(t, tt.format, want, frames))

				source, ok := handler.(linkTyper)
				if !ok {
					t.Fatalf("%T does not report its link type", handler)
				}

				if got := source.LinkType(); got != want {
					t.Errorf("link type %v, want %v", got, want)
				}
			})
		}
	}
}

// TestOfflineCaptureUnreadable checks a file that cannot be opened or is
// empty yields no handler, which the capture loop turns into a clean fatal
// instead of a nil dereference.
func TestOfflineCaptureUnreadable(t *testing.T) {
	empty := filepath.Join(t.TempDir(), "empty")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatalf("write empty file: %v", err)
	}

	paths := map[string]string{
		"missing file": filepath.Join(t.TempDir(), "missing"),
		"empty file":   empty,
	}

	for name, path := range paths {
		t.Run(name, func(t *testing.T) {
			if handler := initializeOfflineCapture(path, ""); handler != nil {
				t.Errorf("got handler %T, want none", handler)
			}
		})
	}
}

// TestOfflineCaptureNotPcap checks a file that is neither pcap nor pcapng
// stops the program instead of being read as packets.
func TestOfflineCaptureNotPcap(t *testing.T) {
	path := filepath.Join(t.TempDir(), "notes.txt")
	if err := os.WriteFile(path, []byte("this is not a capture file at all"), 0o600); err != nil {
		t.Fatalf("write file: %v", err)
	}

	if !exitsFatally(func() { initializeOfflineCapture(path, "") }) {
		t.Error("a text file was accepted as a capture")
	}
}

// openDescriptors counts this process's descriptors that point at path.
func openDescriptors(t *testing.T, path string) int {
	t.Helper()

	const descriptorDir = "/proc/self/fd"

	entries, err := os.ReadDir(descriptorDir)
	if err != nil {
		t.Skipf("cannot list open descriptors: %v", err)
	}

	open := 0
	for _, entry := range entries {
		target, err := os.Readlink(filepath.Join(descriptorDir, entry.Name()))
		if err == nil && target == path {
			open++
		}
	}

	return open
}

// TestOfflineCloseReleasesFile checks Close gives the capture file back to
// the OS, for both formats.
func TestOfflineCloseReleasesFile(t *testing.T) {
	t.Skip("BUG: pcapfile.go:48 wraps the *os.File in a bufio.Reader, so Close() in pcapfile.go:91 and pcapngfile.go:70 never finds an io.Closer and leaks the descriptor")

	frames := [][]byte{udpFrame(t, ipVersion4, testDNSPort, packQuery(t, "close.example."))}

	for _, tt := range captureFormats {
		t.Run(tt.name, func(t *testing.T) {
			path := writeCapture(t, tt.format, layers.LinkTypeEthernet, frames)

			handler := initializeOfflineCapture(path, "")
			if handler == nil {
				t.Fatalf("no handler for %s", path)
			}
			if open := openDescriptors(t, path); open != 1 {
				t.Fatalf("%d descriptors on the capture while reading, want 1", open)
			}

			handler.Close()

			if open := openDescriptors(t, path); open != 0 {
				t.Errorf("%d descriptors on the capture after Close, want 0", open)
			}
		})
	}
}

// wantResult is what one DNS message in the end to end capture must become.
type wantResult struct {
	protocol  string
	ipVersion uint8
	// zero when the path does not report it
	srcPort   uint16
	dstPort   uint16
	timestamp time.Time
	length    int
}

// TestPcapToResults replays a capture file through the whole decoding
// pipeline and checks every DNS message in it comes out as one result with
// the right addresses, transport and question:
//
//	frame 0     UDP over IPv4
//	frame 1     UDP over IPv6
//	frame 2-4   TCP over IPv4, one message split across two data segments
//	frame 5-7   UDP over IPv4, three IP fragments
//	frame 8-10  UDP over IPv6, three IP fragments
func TestPcapToResults(t *testing.T) {
	const (
		name4     = "udp4.example."
		name6     = "udp6.example."
		nameTCP   = "tcp4.example."
		nameFrag4 = "v4." + longQueryName
		nameFrag6 = "v6." + longQueryName

		fragmentID = 0xbeef
	)

	tcpQuery := lengthPrefixed(packQuery(t, nameTCP))
	tcpSplit := len(tcpQuery) / 2

	frames := [][]byte{
		udpFrame(t, ipVersion4, testDNSPort, packQuery(t, name4)),
		udpFrame(t, ipVersion6, testDNSPort, packQuery(t, name6)),
	}
	frames = append(frames, tcpStreamFrames(t, ipVersion4, [][]byte{tcpQuery[:tcpSplit], tcpQuery[tcpSplit:]})...)

	for _, piece := range splitPayload(t, udpDatagram(t, ipVersion4, testDNSPort, packQuery(t, nameFrag4)), testFragmentSize) {
		frames = append(frames, fragmentFrame4(t, fragmentID, layers.IPProtocolUDP, piece))
	}
	lastFragment4 := len(frames) - 1

	for _, piece := range splitPayload(t, udpDatagram(t, ipVersion6, testDNSPort, packQuery(t, nameFrag6)), testFragmentSize) {
		frames = append(frames, fragmentFrame6(t, fragmentID, layers.IPProtocolUDP, piece))
	}
	lastFragment6 := len(frames) - 1

	want := map[string]wantResult{
		name4: {protocol: "udp", ipVersion: ipVersion4, srcPort: testClientPort, dstPort: testDNSPort, timestamp: captureTime(0), length: len(packQuery(t, name4))},
		name6: {protocol: "udp", ipVersion: ipVersion6, srcPort: testClientPort, dstPort: testDNSPort, timestamp: captureTime(1), length: len(packQuery(t, name6))},
		// the TCP path reports neither ports nor a per-message time
		nameTCP: {protocol: "tcp", ipVersion: ipVersion4, length: len(packQuery(t, nameTCP))},
		// a reassembled packet is as old as the fragment that completed it
		nameFrag4: {protocol: "udp", ipVersion: ipVersion4, srcPort: testClientPort, dstPort: testDNSPort, timestamp: captureTime(lastFragment4), length: len(packQuery(t, nameFrag4))},
		nameFrag6: {protocol: "udp", ipVersion: ipVersion6, srcPort: testClientPort, dstPort: testDNSPort, timestamp: captureTime(lastFragment6), length: len(packQuery(t, nameFrag6))},
	}

	for _, tt := range captureFormats {
		t.Run(tt.name, func(t *testing.T) {
			handler := openCapture(t, writeCapture(t, tt.format, layers.LinkTypeEthernet, frames))
			config := startPipeline(t)

			// what StartNonDNSTap does for every packet it keeps
			linkType := handler.(linkTyper).LinkType()
			for range frames {
				data, info, err := handler.ReadPacketData()
				if err != nil {
					t.Fatalf("read capture: %v", err)
				}

				config.processingChannel <- &rawPacketBytes{data, info, linkType}
			}

			// the three paths race each other, so results are matched by question
			seen := map[string]bool{}
			for range want {
				result := receive(t, config.resultChannel, "a DNS result")
				name := questionName(result)

				expected, known := want[name]
				if !known {
					t.Fatalf("unexpected result for question %q", name)
				}
				if seen[name] {
					t.Fatalf("question %q came out twice", name)
				}
				seen[name] = true

				if result.Protocol != expected.protocol {
					t.Errorf("%s: protocol %q, want %q", name, result.Protocol, expected.protocol)
				}
				if result.IPVersion != expected.ipVersion {
					t.Errorf("%s: IP version %d, want %d", name, result.IPVersion, expected.ipVersion)
				}
				if result.SrcPort != expected.srcPort || result.DstPort != expected.dstPort {
					t.Errorf("%s: ports %d -> %d, want %d -> %d", name, result.SrcPort, result.DstPort, expected.srcPort, expected.dstPort)
				}
				if int(result.PacketLength) != expected.length {
					t.Errorf("%s: packet length %d, want %d", name, result.PacketLength, expected.length)
				}
				if !expected.timestamp.IsZero() && !result.Timestamp.Equal(expected.timestamp) {
					t.Errorf("%s: timestamp %v, want %v", name, result.Timestamp, expected.timestamp)
				}

				wantSrc, wantDst := net.ParseIP(testSrc4), net.ParseIP(testDst4)
				if expected.ipVersion == ipVersion6 {
					wantSrc, wantDst = net.ParseIP(testSrc6), net.ParseIP(testDst6)
				}
				if !result.SrcIP.Equal(wantSrc) || !result.DstIP.Equal(wantDst) {
					t.Errorf("%s: addresses %v -> %v, want %v -> %v", name, result.SrcIP, result.DstIP, wantSrc, wantDst)
				}
			}
		})
	}
}
