package capture

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	mkdns "github.com/miekg/dns"
	log "github.com/sirupsen/logrus"

	"github.com/mosajjal/dnsmonster/internal/util"
)

const (
	testSrc4 = "10.0.0.1"
	testDst4 = "10.0.0.2"
	testSrc6 = "2001:db8::1"
	testDst6 = "2001:db8::2"

	testClientPort = 12345
	testDNSPort    = 53

	testHopLimit = 64

	// fragments carry their offset in units of 8 bytes
	fragmentUnit = 8

	// generous enough for a loaded CI runner; a passing test never waits it out
	testTimeout = 5 * time.Second

	// no garbage collection tick may fire during a test
	testGcTime = time.Hour

	testChannelSize = 64
)

// packQuery returns the wire form of an A query for name.
func packQuery(t *testing.T, name string) []byte {
	t.Helper()

	msg := mkdns.Msg{}
	msg.SetQuestion(name, mkdns.TypeA)

	wire, err := msg.Pack()
	if err != nil {
		t.Fatalf("pack %s: %v", name, err)
	}

	return wire
}

// serialize turns layers into wire bytes with lengths and checksums filled in.
func serialize(t *testing.T, packetLayers ...gopacket.SerializableLayer) []byte {
	t.Helper()

	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	if err := gopacket.SerializeLayers(buf, opts, packetLayers...); err != nil {
		t.Fatalf("serialize: %v", err)
	}

	return buf.Bytes()
}

func testEthernet(etherType layers.EthernetType) *layers.Ethernet {
	return &layers.Ethernet{
		SrcMAC:       net.HardwareAddr{0, 0, 0, 0, 0, 1},
		DstMAC:       net.HardwareAddr{0, 0, 0, 0, 0, 2},
		EthernetType: etherType,
	}
}

func testIPv4(protocol layers.IPProtocol) *layers.IPv4 {
	return &layers.IPv4{
		Version:  ipVersion4,
		IHL:      5,
		TTL:      testHopLimit,
		Protocol: protocol,
		SrcIP:    net.ParseIP(testSrc4).To4(),
		DstIP:    net.ParseIP(testDst4).To4(),
	}
}

func testIPv6(nextHeader layers.IPProtocol) *layers.IPv6 {
	return &layers.IPv6{
		Version:    ipVersion6,
		HopLimit:   testHopLimit,
		NextHeader: nextHeader,
		SrcIP:      net.ParseIP(testSrc6),
		DstIP:      net.ParseIP(testDst6),
	}
}

// testNetwork returns the IP layer of the wanted version and its EtherType.
func testNetwork(t *testing.T, ipVersion uint8, protocol layers.IPProtocol) (gopacket.NetworkLayer, layers.EthernetType) {
	t.Helper()

	switch ipVersion {
	case ipVersion4:
		return testIPv4(protocol), layers.EthernetTypeIPv4
	case ipVersion6:
		return testIPv6(protocol), layers.EthernetTypeIPv6
	}

	t.Fatalf("unsupported IP version %d", ipVersion)
	return nil, 0
}

// udpDatagram returns a UDP header followed by payload, client port to dstPort.
func udpDatagram(t *testing.T, ipVersion uint8, dstPort uint16, payload []byte) []byte {
	t.Helper()

	network, _ := testNetwork(t, ipVersion, layers.IPProtocolUDP)
	udp := &layers.UDP{SrcPort: testClientPort, DstPort: layers.UDPPort(dstPort)}
	if err := udp.SetNetworkLayerForChecksum(network); err != nil {
		t.Fatalf("checksum layer: %v", err)
	}

	return serialize(t, udp, gopacket.Payload(payload))
}

// udpPacket returns an IP packet, without link layer, carrying payload over UDP.
func udpPacket(t *testing.T, ipVersion uint8, dstPort uint16, payload []byte) []byte {
	t.Helper()

	network, _ := testNetwork(t, ipVersion, layers.IPProtocolUDP)
	datagram := udpDatagram(t, ipVersion, dstPort, payload)

	return serialize(t, network.(gopacket.SerializableLayer), gopacket.Payload(datagram))
}

// udpFrame returns an Ethernet frame carrying payload over UDP.
func udpFrame(t *testing.T, ipVersion uint8, dstPort uint16, payload []byte) []byte {
	t.Helper()

	network, etherType := testNetwork(t, ipVersion, layers.IPProtocolUDP)
	datagram := udpDatagram(t, ipVersion, dstPort, payload)

	return serialize(t, testEthernet(etherType), network.(gopacket.SerializableLayer), gopacket.Payload(datagram))
}

// tcpFrame returns an Ethernet frame holding one TCP segment towards the DNS
// port. Flags and sequence number come from segment.
func tcpFrame(t *testing.T, ipVersion uint8, segment layers.TCP, payload []byte) []byte {
	t.Helper()

	network, etherType := testNetwork(t, ipVersion, layers.IPProtocolTCP)
	segment.SrcPort = testClientPort
	segment.DstPort = testDNSPort
	if err := segment.SetNetworkLayerForChecksum(network); err != nil {
		t.Fatalf("checksum layer: %v", err)
	}

	return serialize(t, testEthernet(etherType), network.(gopacket.SerializableLayer), &segment, gopacket.Payload(payload))
}

// tcpStreamFrames returns a SYN followed by one data segment per chunk.
func tcpStreamFrames(t *testing.T, ipVersion uint8, chunks [][]byte) [][]byte {
	t.Helper()

	const initialSeq = 1000

	frames := [][]byte{tcpFrame(t, ipVersion, layers.TCP{Seq: initialSeq, SYN: true}, nil)}

	seq := uint32(initialSeq + 1)
	for _, chunk := range chunks {
		frames = append(frames, tcpFrame(t, ipVersion, layers.TCP{Seq: seq, ACK: true, PSH: true}, chunk))
		seq += uint32(len(chunk))
	}

	return frames
}

// lengthPrefixed frames a DNS message the way DNS over TCP does: a 2-byte
// big-endian length, then the message.
func lengthPrefixed(message []byte) []byte {
	framed := []byte{byte(len(message) >> 8), byte(len(message))}

	return append(framed, message...)
}

// fragment is one piece of an IP payload and where it belongs.
type fragment struct {
	offset uint16 // in bytes
	more   bool
	data   []byte
}

// splitPayload cuts payload into fragments of at most size bytes, e.g. 100
// bytes at size 48 become offsets 0, 48 and 96.
func splitPayload(t *testing.T, payload []byte, size int) []fragment {
	t.Helper()

	if size%fragmentUnit != 0 {
		t.Fatalf("fragment size %d is not a multiple of %d", size, fragmentUnit)
	}

	var fragments []fragment
	for offset := 0; offset < len(payload); offset += size {
		end := min(offset+size, len(payload))
		fragments = append(fragments, fragment{
			offset: uint16(offset),
			more:   end < len(payload),
			data:   payload[offset:end],
		})
	}

	return fragments
}

// fragmentFrame4 returns an Ethernet frame holding one IPv4 fragment.
func fragmentFrame4(t *testing.T, id uint16, protocol layers.IPProtocol, piece fragment) []byte {
	t.Helper()

	ip := testIPv4(protocol)
	ip.Id = id
	ip.FragOffset = piece.offset / fragmentUnit
	if piece.more {
		ip.Flags = layers.IPv4MoreFragments
	}

	return serialize(t, testEthernet(layers.EthernetTypeIPv4), ip, gopacket.Payload(piece.data))
}

// fragmentFrame6 returns an Ethernet frame holding one IPv6 fragment.
func fragmentFrame6(t *testing.T, id uint32, protocol layers.IPProtocol, piece fragment) []byte {
	t.Helper()

	header := &layers.IPv6Fragment{
		NextHeader:     protocol,
		FragmentOffset: piece.offset / fragmentUnit,
		MoreFragments:  piece.more,
		Identification: id,
	}

	return serialize(t,
		testEthernet(layers.EthernetTypeIPv6),
		testIPv6(layers.IPProtocolIPv6Fragment),
		header,
		gopacket.Payload(piece.data),
	)
}

// setMaskSizes keeps full addresses unless a test asks otherwise, and restores
// the global flags afterwards.
func setMaskSizes(t *testing.T, maskSize4, maskSize6 int) {
	t.Helper()

	original4, original6 := util.GeneralFlags.MaskSize4, util.GeneralFlags.MaskSize6
	t.Cleanup(func() {
		util.GeneralFlags.MaskSize4, util.GeneralFlags.MaskSize6 = original4, original6
	})

	util.GeneralFlags.MaskSize4, util.GeneralFlags.MaskSize6 = maskSize4, maskSize6
}

func setFullMasks(t *testing.T) {
	t.Helper()

	setMaskSizes(t, 8*net.IPv4len, 8*net.IPv6len)
}

// fatalExit is what a trapped log.Fatal panics with.
type fatalExit struct{ code int }

// exitsFatally reports whether fn ends in log.Fatal. The process exit is
// swapped for a panic so the test survives it.
func exitsFatally(fn func()) (exited bool) {
	logger := log.StandardLogger()
	original := logger.ExitFunc
	logger.ExitFunc = func(code int) { panic(fatalExit{code}) }

	defer func() {
		logger.ExitFunc = original

		recovered := recover()
		if recovered == nil {
			return
		}
		if _, ok := recovered.(fatalExit); !ok {
			panic(recovered)
		}

		exited = true
	}()

	fn()

	return false
}

// receive waits for one value, failing the test instead of hanging.
func receive[T any](t *testing.T, ch <-chan T, what string) T {
	t.Helper()

	select {
	case value := <-ch:
		return value
	case <-time.After(testTimeout):
		t.Fatalf("timed out waiting for %s", what)
	}

	var zero T
	return zero
}

// startPipeline wires a config the way CheckFlagsAndStart does, minus the
// packet source, and stops every stage when the test ends:
//
//	processingChannel -> worker -+-> resultChannel
//	                             +-> defraggers ---> decoder -> resultChannel
//	                             +-> tcpAssembler -> decoder -> resultChannel
func startPipeline(t *testing.T) *captureConfig {
	t.Helper()

	return startPipelineWith(t, func(*captureConfig) {})
}

// startPipelineWith is startPipeline for flags the stages read as they
// start: configure runs before any of them does.
func startPipelineWith(t *testing.T, configure func(config *captureConfig)) *captureConfig {
	t.Helper()

	setFullMasks(t)

	config := &captureConfig{
		Port:               testDNSPort,
		PacketHandlerCount: 1, // one worker keeps UDP results in packet order
		processingChannel:  make(chan *rawPacketBytes, testChannelSize),
		ip4Defrgger:        make(chan ipv4ToDefrag, testChannelSize),
		ip6Defrgger:        make(chan ipv6FragmentInfo, testChannelSize),
		ip4DefrggerReturn:  make(chan ipv4Defragged, testChannelSize),
		ip6DefrggerReturn:  make(chan ipv6Defragged, testChannelSize),
		tcpAssembly:        make(chan tcpPacket, testChannelSize),
		tcpReturnChannel:   make(chan tcpData, testChannelSize),
		resultChannel:      make(chan util.DNSResult, testChannelSize),
	}
	configure(config)

	ctx, cancel := context.WithCancel(context.Background())
	stages := []func() error{
		func() error { return tcpAssembler(ctx, config.tcpAssembly, config.tcpReturnChannel, testGcTime) },
		func() error { return ipv4Defragger(ctx, config.ip4Defrgger, config.ip4DefrggerReturn, testGcTime) },
		func() error { return ipv6Defragger(ctx, config.ip6Defrgger, config.ip6DefrggerReturn, testGcTime) },
		func() error { return config.StartPacketDecoder(ctx) },
	}

	var running sync.WaitGroup
	for _, stage := range stages {
		running.Add(1)
		go func() {
			defer running.Done()

			if err := stage(); err != nil {
				t.Errorf("pipeline stage: %v", err)
			}
		}()
	}

	t.Cleanup(func() {
		cancel()
		running.Wait()
	})

	return config
}

// questionName returns the first question of a result, or "" when there is none.
func questionName(result util.DNSResult) string {
	if len(result.DNS.Question) == 0 {
		return ""
	}

	return result.DNS.Question[0].Name
}

// startStage runs one pipeline stage until the test ends and checks it
// stops cleanly on cancellation.
func startStage(t *testing.T, stage func(ctx context.Context) error) {
	t.Helper()

	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan error, 1)
	go func() { stopped <- stage(ctx) }()

	t.Cleanup(func() {
		cancel()

		if err := receive(t, stopped, "the stage to stop"); err != nil {
			t.Errorf("stage stopped with %v, want nil", err)
		}
	})
}
