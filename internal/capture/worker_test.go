package capture

import (
	"net"
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/rcrowley/go-metrics"

	"github.com/mosajjal/dnsmonster/internal/util"
)

const (
	sentinelName = "sentinel.example."

	testOtherPort = 8080
	testVLAN      = 42

	ethernetHeaderSize = 14
)

// cookedHeader6 is the 16-byte Linux cooked capture header of an IPv6
// packet: packet type, ARPHRD_ETHER, address length, 8 address bytes, then
// the EtherType.
var cookedHeader6 = []byte{0, 0, 0, 1, 0, 6, 0, 0, 0, 0, 0, 1, 0, 0, 0x86, 0xdd}

// TestWorkerNoEthernetFrame checks --noetherframe decodes packets that start
// at the IP header, picking IPv4 or IPv6 from the version nibble.
func TestWorkerNoEthernetFrame(t *testing.T) {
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
			const name = "raw-ip.example."

			// the flag is read when the worker starts, so set it before the pipeline
			config := startPipelineWith(t, func(config *captureConfig) { config.NoEthernetframe = true })
			config.processingChannel <- &rawPacketBytes{bytes: udpPacket(t, tt.ipVersion, testDNSPort, packQuery(t, name))}

			result := receive(t, config.resultChannel, "a DNS result")

			if got := questionName(result); got != name {
				t.Errorf("question %q, want %q", got, name)
			}
			if result.IPVersion != tt.ipVersion {
				t.Errorf("IP version %d, want %d", result.IPVersion, tt.ipVersion)
			}
			if !result.SrcIP.Equal(net.ParseIP(tt.wantSrc)) || !result.DstIP.Equal(net.ParseIP(tt.wantDst)) {
				t.Errorf("addresses %v -> %v, want %s -> %s", result.SrcIP, result.DstIP, tt.wantSrc, tt.wantDst)
			}
		})
	}
}

// TestWorkerVLAN checks an 802.1Q tagged frame is decoded like an untagged
// one: mirror ports usually keep the tag.
func TestWorkerVLAN(t *testing.T) {
	const name = "vlan.example."

	network, etherType := testNetwork(t, ipVersion4, layers.IPProtocolUDP)
	tag := &layers.Dot1Q{VLANIdentifier: testVLAN, Type: etherType}
	frame := serialize(t,
		testEthernet(layers.EthernetTypeDot1Q),
		tag,
		network.(gopacket.SerializableLayer),
		gopacket.Payload(udpDatagram(t, ipVersion4, testDNSPort, packQuery(t, name))),
	)

	config := startPipeline(t)
	config.processingChannel <- &rawPacketBytes{bytes: frame}

	result := receive(t, config.resultChannel, "a DNS result")
	if got := questionName(result); got != name {
		t.Errorf("question %q, want %q", got, name)
	}
}

// TestWorkerIgnoresNonDNS checks packets that are not DNS on the monitored
// port produce no result. Each is followed by a sentinel query through the
// same single worker: the first result out must be the sentinel.
func TestWorkerIgnoresNonDNS(t *testing.T) {
	arp := serialize(t, testEthernet(layers.EthernetTypeARP), &layers.ARP{
		AddrType:          layers.LinkTypeEthernet,
		Protocol:          layers.EthernetTypeIPv4,
		HwAddressSize:     6,
		ProtAddressSize:   net.IPv4len,
		Operation:         layers.ARPRequest,
		SourceHwAddress:   []byte{0, 0, 0, 0, 0, 1},
		SourceProtAddress: net.ParseIP(testSrc4).To4(),
		DstHwAddress:      []byte{0, 0, 0, 0, 0, 0},
		DstProtAddress:    net.ParseIP(testDst4).To4(),
	})

	tests := []struct {
		name  string
		frame []byte
		// how many decoding errors the frame must add to the metric
		wantErrors int64
	}{
		{name: "DNS on another UDP port", frame: udpFrame(t, ipVersion4, testOtherPort, packQuery(t, "other-port.example."))},
		{name: "DNS on another UDP port over IPv6", frame: udpFrame(t, ipVersion6, testOtherPort, packQuery(t, "other-port.example."))},
		{name: "not DNS on the DNS port", frame: udpFrame(t, ipVersion4, testDNSPort, []byte("hi"))},
		{name: "ARP", frame: arp},
		{name: "frame cut inside the Ethernet header", frame: udpFrame(t, ipVersion4, testDNSPort, packQuery(t, "cut.example."))[:ethernetHeaderSize-1], wantErrors: 1},
		{name: "frame cut inside the IP header", frame: udpFrame(t, ipVersion4, testDNSPort, packQuery(t, "cut.example."))[:ethernetHeaderSize+4], wantErrors: 1},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			config := startPipeline(t)

			decodingErrors := metrics.GetOrRegisterCounter("decodingErrors", metrics.DefaultRegistry)
			before := decodingErrors.Count()

			config.processingChannel <- &rawPacketBytes{bytes: tt.frame}
			config.processingChannel <- &rawPacketBytes{bytes: udpFrame(t, ipVersion4, testDNSPort, packQuery(t, sentinelName))}

			result := receive(t, config.resultChannel, "the sentinel result")
			if got := questionName(result); got != sentinelName {
				t.Errorf("got a result for question %q, want none before the sentinel", got)
			}

			if got := decodingErrors.Count() - before; got != tt.wantErrors {
				t.Errorf("decodingErrors rose by %d, want %d", got, tt.wantErrors)
			}
		})
	}
}

// TestWorkerMasksAddresses checks --masksize4 and --masksize6 are applied to
// both ends of a captured flow before it reaches any output.
func TestWorkerMasksAddresses(t *testing.T) {
	const (
		maskSize4 = 24
		maskSize6 = 32
	)

	tests := []struct {
		name      string
		ipVersion uint8
		wantSrc   string
		wantDst   string
	}{
		{name: "IPv4", ipVersion: ipVersion4, wantSrc: "10.0.0.0", wantDst: "10.0.0.0"},
		{name: "IPv6", ipVersion: ipVersion6, wantSrc: "2001:db8::", wantDst: "2001:db8::"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			config := startPipeline(t)
			setMaskSizes(t, maskSize4, maskSize6)

			config.processingChannel <- &rawPacketBytes{bytes: udpFrame(t, tt.ipVersion, testDNSPort, packQuery(t, "masked.example."))}

			result := receive(t, config.resultChannel, "a DNS result")
			if result.SrcIP.String() != tt.wantSrc || result.DstIP.String() != tt.wantDst {
				t.Errorf("addresses %v -> %v, want %s -> %s", result.SrcIP, result.DstIP, tt.wantSrc, tt.wantDst)
			}
		})
	}
}

// TestWorkerIPv6FragmentNoEthernet checks IPv6 fragments reassemble when the
// capture has no Ethernet header, as with `tcpdump -i any` or --noetherframe.
func TestWorkerIPv6FragmentNoEthernet(t *testing.T) {
	t.Skip("BUG: packet.go:174 re-decodes the packet as Ethernet whatever its framing and packet.go:175 type-asserts the missing fragment layer, so one IPv6 fragment in a cooked or --noetherframe capture panics the process")

	const name = "v6." + longQueryName

	tests := []struct {
		name       string
		linkType   layers.LinkType
		linkHeader []byte
		configure  func(config *captureConfig)
	}{
		{name: "cooked capture", linkType: layers.LinkTypeLinuxSLL, linkHeader: cookedHeader6, configure: func(*captureConfig) {}},
		{name: "no ethernet frame", configure: func(config *captureConfig) { config.NoEthernetframe = true }},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			config := startPipelineWith(t, tt.configure)

			datagram := udpDatagram(t, ipVersion6, testDNSPort, packQuery(t, name))
			for _, piece := range splitPayload(t, datagram, testFragmentSize) {
				ipPacket := fragmentFrame6(t, testFlowID, layers.IPProtocolUDP, piece)[ethernetHeaderSize:]
				frame := append(append([]byte{}, tt.linkHeader...), ipPacket...)

				config.processingChannel <- &rawPacketBytes{bytes: frame, linkType: tt.linkType}
			}

			result := receive(t, config.resultChannel, "the reassembled DNS result")
			if got := questionName(result); got != name {
				t.Errorf("question %q, want %q", got, name)
			}
		})
	}
}

// TestDecoderTCPMessages checks the decoder turns reassembled TCP payloads
// into results and drops one that is not DNS without stalling.
func TestDecoderTCPMessages(t *testing.T) {
	const name = "decoder.tcp.example."

	config := startPipeline(t)
	query := packQuery(t, name)

	src, dst := net.ParseIP(testSrc6), net.ParseIP(testDst6)
	config.tcpReturnChannel <- tcpData{IPVersion: ipVersion6, data: []byte("not dns"), SrcIP: src, DstIP: dst, timestamp: captureTime(0)}
	config.tcpReturnChannel <- tcpData{IPVersion: ipVersion6, data: query, SrcIP: src, DstIP: dst, timestamp: captureTime(1)}

	result := receive(t, config.resultChannel, "a DNS result")

	if got := questionName(result); got != name {
		t.Fatalf("got a result for question %q, want %q", got, name)
	}
	if result.Protocol != "tcp" {
		t.Errorf("protocol %q, want tcp", result.Protocol)
	}
	if result.IPVersion != ipVersion6 {
		t.Errorf("IP version %d, want %d", result.IPVersion, ipVersion6)
	}
	if !result.SrcIP.Equal(src) || !result.DstIP.Equal(dst) {
		t.Errorf("addresses %v -> %v, want %v -> %v", result.SrcIP, result.DstIP, src, dst)
	}
	if !result.Timestamp.Equal(captureTime(1)) {
		t.Errorf("timestamp %v, want %v", result.Timestamp, captureTime(1))
	}
	if int(result.PacketLength) != len(query) {
		t.Errorf("packet length %d, want %d", result.PacketLength, len(query))
	}
}

// TestDecoderDefraggedProtocols checks a reassembled packet is only decoded
// when it carries UDP or TCP: anything else, such as a fragmented ping, is
// dropped and the next packet still comes through.
func TestDecoderDefraggedProtocols(t *testing.T) {
	const name = "defragged.example."

	query := packQuery(t, name)

	t.Run("IPv4", func(t *testing.T) {
		config := startPipeline(t)

		ping := testIPv4(layers.IPProtocolICMPv4)
		ping.Payload = udpDatagram(t, ipVersion4, testDNSPort, query)
		dns := testIPv4(layers.IPProtocolUDP)
		dns.Payload = udpDatagram(t, ipVersion4, testDNSPort, query)

		config.ip4DefrggerReturn <- ipv4Defragged{ip: *ping, timestamp: captureTime(0)}
		config.ip4DefrggerReturn <- ipv4Defragged{ip: *dns, timestamp: captureTime(1)}

		assertDefraggedResult(t, config, name, ipVersion4)
	})

	t.Run("IPv6", func(t *testing.T) {
		config := startPipeline(t)

		ping := testIPv6(layers.IPProtocolICMPv6)
		ping.Payload = udpDatagram(t, ipVersion6, testDNSPort, query)
		dns := testIPv6(layers.IPProtocolUDP)
		dns.Payload = udpDatagram(t, ipVersion6, testDNSPort, query)

		config.ip6DefrggerReturn <- ipv6Defragged{ip: *ping, timestamp: captureTime(0)}
		config.ip6DefrggerReturn <- ipv6Defragged{ip: *dns, timestamp: captureTime(1)}

		assertDefraggedResult(t, config, name, ipVersion6)
	})
}

// assertDefraggedResult checks the first result out is the UDP packet sent
// second, at captureTime(1), and not the one that had to be dropped.
func assertDefraggedResult(t *testing.T, config *captureConfig, name string, ipVersion uint8) {
	t.Helper()

	result := receive(t, config.resultChannel, "a DNS result")

	if got := questionName(result); got != name {
		t.Fatalf("got a result for question %q, want %q", got, name)
	}
	if !result.Timestamp.Equal(captureTime(1)) {
		t.Errorf("timestamp %v, want %v: the dropped packet came through", result.Timestamp, captureTime(1))
	}
	if result.Protocol != "udp" || result.IPVersion != ipVersion {
		t.Errorf("got %s over IPv%d, want udp over IPv%d", result.Protocol, result.IPVersion, ipVersion)
	}
	if result.SrcPort != testClientPort || result.DstPort != testDNSPort {
		t.Errorf("ports %d -> %d, want %d -> %d", result.SrcPort, result.DstPort, testClientPort, testDNSPort)
	}
}

// TestDecoderDefraggedTCP checks a TCP segment that arrived as IP fragments
// is handed to the TCP assembler once reassembled, for both IP versions.
func TestDecoderDefraggedTCP(t *testing.T) {
	// only the TCP header and payload: what follows the IP header
	segmentOf := func(ipVersion uint8, networkHeaderSize int) []byte {
		frame := tcpFrame(t, ipVersion, layers.TCP{Seq: 1, SYN: true}, nil)

		return frame[ethernetHeaderSize+networkHeaderSize:]
	}

	const (
		ipv4HeaderSize = 20
		ipv6HeaderSize = 40
	)

	// no assembler runs here, so the hand-off stays in the channel
	config := &captureConfig{
		Port:              testDNSPort,
		ip4DefrggerReturn: make(chan ipv4Defragged, testChannelSize),
		ip6DefrggerReturn: make(chan ipv6Defragged, testChannelSize),
		tcpAssembly:       make(chan tcpPacket, testChannelSize),
		resultChannel:     make(chan util.DNSResult, testChannelSize),
	}
	startStage(t, config.StartPacketDecoder)

	ip4 := testIPv4(layers.IPProtocolTCP)
	ip4.Payload = segmentOf(ipVersion4, ipv4HeaderSize)
	config.ip4DefrggerReturn <- ipv4Defragged{ip: *ip4, timestamp: captureTime(0)}

	segment := receive(t, config.tcpAssembly, "the IPv4 TCP segment")
	if segment.IPVersion != ipVersion4 || segment.tcp.DstPort != testDNSPort || !segment.tcp.SYN {
		t.Errorf("got IPv%d segment to port %d (SYN=%v), want an IPv4 SYN to port %d", segment.IPVersion, segment.tcp.DstPort, segment.tcp.SYN, testDNSPort)
	}

	ip6 := testIPv6(layers.IPProtocolTCP)
	ip6.Payload = segmentOf(ipVersion6, ipv6HeaderSize)
	config.ip6DefrggerReturn <- ipv6Defragged{ip: *ip6, timestamp: captureTime(1)}

	segment = receive(t, config.tcpAssembly, "the IPv6 TCP segment")
	if segment.IPVersion != ipVersion6 || segment.tcp.DstPort != testDNSPort || !segment.tcp.SYN {
		t.Errorf("got IPv%d segment to port %d (SYN=%v), want an IPv6 SYN to port %d", segment.IPVersion, segment.tcp.DstPort, segment.tcp.SYN, testDNSPort)
	}
	if !segment.timestamp.Equal(captureTime(1)) {
		t.Errorf("timestamp %v, want %v", segment.timestamp, captureTime(1))
	}
}
