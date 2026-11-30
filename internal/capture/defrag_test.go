package capture

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

const (
	testFlowID  = 0x1234
	otherFlowID = 0x5678

	// three fragments: bytes 0-47, 48-95 and 96-119
	testPayloadSize = 120
)

// testPayload returns size distinct-looking bytes, so a reassembly that
// swaps or repeats fragments cannot go unnoticed.
func testPayload(size int) []byte {
	payload := make([]byte, size)
	for i := range payload {
		payload[i] = byte(i)
	}

	return payload
}

// fragmentLayer6 returns the decoded form of one IPv6 fragment header.
func fragmentLayer6(id uint32, piece fragment) *layers.IPv6Fragment {
	return &layers.IPv6Fragment{
		BaseLayer:      layers.BaseLayer{Payload: piece.data},
		NextHeader:     layers.IPProtocolUDP,
		FragmentOffset: piece.offset / fragmentUnit,
		MoreFragments:  piece.more,
		Identification: id,
	}
}

// feed6 hands the fragments to the defragmenter in the given order and
// returns what each call produced.
func feed6(t *testing.T, defragmenter *IPv6Defragmenter, id uint32, pieces []fragment, order []int) []*layers.IPv6 {
	t.Helper()

	ip := testIPv6(layers.IPProtocolIPv6Fragment)

	var outputs []*layers.IPv6
	for _, index := range order {
		out, err := defragmenter.DefragIPv6(ip, fragmentLayer6(id, pieces[index]))
		if err != nil {
			t.Fatalf("fragment %d: %v", index, err)
		}

		outputs = append(outputs, out)
	}

	return outputs
}

// assertOnlyLast checks reassembly produced nothing until the final call,
// and returns that final packet.
func assertOnlyLast(t *testing.T, outputs []*layers.IPv6) *layers.IPv6 {
	t.Helper()

	last := len(outputs) - 1
	for index, out := range outputs[:last] {
		if out != nil {
			t.Fatalf("call %d returned a packet before all fragments arrived", index)
		}
	}

	if outputs[last] == nil {
		t.Fatal("no packet after the last fragment")
	}

	return outputs[last]
}

// TestDefragIPv6Order checks three fragments reassemble into the original
// payload whatever order they arrive in, duplicates included: fragments of a
// DNS answer take different routes and retransmit.
func TestDefragIPv6Order(t *testing.T) {
	payload := testPayload(testPayloadSize)
	pieces := splitPayload(t, payload, testFragmentSize)

	orders := [][]int{
		{0, 1, 2},
		{0, 2, 1},
		{1, 0, 2},
		{1, 2, 0},
		{2, 0, 1},
		{2, 1, 0},
		// a fragment seen twice must be counted once
		{0, 0, 1, 2},
		{0, 1, 1, 2},
		{2, 2, 1, 0},
		{2, 1, 2, 0},
	}

	for _, order := range orders {
		t.Run(fmt.Sprint(order), func(t *testing.T) {
			outputs := feed6(t, NewIPv6Defragmenter(), testFlowID, pieces, order)
			packet := assertOnlyLast(t, outputs)

			if !bytes.Equal(packet.Payload, payload) {
				t.Errorf("reassembled payload differs: got %d bytes, want %d", len(packet.Payload), len(payload))
			}
			if int(packet.Length) != len(payload) {
				t.Errorf("length %d, want %d", packet.Length, len(payload))
			}

			// the fragment header is gone, so the packet must name its real payload
			if packet.NextHeader != layers.IPProtocolUDP {
				t.Errorf("next header %v, want UDP", packet.NextHeader)
			}
			if packet.SrcIP.String() != testSrc6 || packet.DstIP.String() != testDst6 {
				t.Errorf("addresses %v -> %v, want %s -> %s", packet.SrcIP, packet.DstIP, testSrc6, testDst6)
			}
			if packet.HopLimit != testHopLimit {
				t.Errorf("hop limit %d, want %d", packet.HopLimit, testHopLimit)
			}
		})
	}
}

// TestDefragIPv6Incomplete checks a packet with a fragment missing is never
// returned: a partial DNS message would be reported as garbage.
func TestDefragIPv6Incomplete(t *testing.T) {
	pieces := splitPayload(t, testPayload(testPayloadSize), testFragmentSize)

	orders := map[string][]int{
		"first missing":  {1, 2},
		"middle missing": {0, 2},
		"last missing":   {0, 1},
		"last only":      {2},
	}

	for name, order := range orders {
		t.Run(name, func(t *testing.T) {
			for index, out := range feed6(t, NewIPv6Defragmenter(), testFlowID, pieces, order) {
				if out != nil {
					t.Errorf("call %d returned a %d byte packet from an incomplete set", index, len(out.Payload))
				}
			}
		})
	}
}

// TestDefragIPv6SeparateFlows checks fragments are only joined with others
// of the same identification, and that an identification can be reused once
// its packet is complete.
func TestDefragIPv6SeparateFlows(t *testing.T) {
	first := testPayload(testPayloadSize)
	second := bytes.Repeat([]byte{0xab}, testPayloadSize)

	firstPieces := splitPayload(t, first, testFragmentSize)
	secondPieces := splitPayload(t, second, testFragmentSize)
	defragmenter := NewIPv6Defragmenter()

	// interleave the two packets: neither may complete on the other's fragments
	for _, out := range feed6(t, defragmenter, testFlowID, firstPieces, []int{0, 1}) {
		if out != nil {
			t.Fatal("first packet completed without its last fragment")
		}
	}
	for _, out := range feed6(t, defragmenter, otherFlowID, secondPieces, []int{1, 2}) {
		if out != nil {
			t.Fatal("second packet completed without its first fragment")
		}
	}

	packet := assertOnlyLast(t, feed6(t, defragmenter, testFlowID, firstPieces, []int{2}))
	if !bytes.Equal(packet.Payload, first) {
		t.Error("first packet picked up bytes of the second")
	}

	packet = assertOnlyLast(t, feed6(t, defragmenter, otherFlowID, secondPieces, []int{0}))
	if !bytes.Equal(packet.Payload, second) {
		t.Error("second packet picked up bytes of the first")
	}

	// the sender reuses the identification for its next packet
	packet = assertOnlyLast(t, feed6(t, defragmenter, testFlowID, secondPieces, []int{0, 1, 2}))
	if !bytes.Equal(packet.Payload, second) {
		t.Error("a reused identification returned bytes of the previous packet")
	}
}

// TestDefragIPv6Overlap checks overlapping fragments are refused instead of
// stitched together: overlap is how fragmentation attacks hide a payload.
//
//	bytes  0       16      24      32
//	A      |-------|
//	B          |---|                    overlaps A
//	C                      |-------|    last; byte counts add up, 16-24 is a hole
func TestDefragIPv6Overlap(t *testing.T) {
	payload := testPayload(32)
	pieces := []fragment{
		{offset: 0, more: true, data: payload[0:16]},
		{offset: 8, more: true, data: payload[8:16]},
		{offset: 24, more: false, data: payload[24:32]},
	}

	defragmenter := NewIPv6Defragmenter()
	ip := testIPv6(layers.IPProtocolIPv6Fragment)

	for index, piece := range pieces[:2] {
		out, err := defragmenter.DefragIPv6(ip, fragmentLayer6(testFlowID, piece))
		if out != nil || err != nil {
			t.Fatalf("fragment %d: got packet %v and error %v, want neither yet", index, out != nil, err)
		}
	}

	out, err := defragmenter.DefragIPv6(ip, fragmentLayer6(testFlowID, pieces[2]))
	if out != nil {
		t.Errorf("overlapping fragments produced a %d byte packet", len(out.Payload))
	}
	if err == nil {
		t.Error("overlapping fragments were not reported")
	}
}

// TestDefragIPv6Discard checks DiscardOlderThan drops only flows idle since
// before the deadline, and that a late fragment cannot complete a dropped
// flow: half-received packets must not pile up for ever.
func TestDefragIPv6Discard(t *testing.T) {
	const idle = time.Minute

	pieces := splitPayload(t, testPayload(testPayloadSize), testFragmentSize)
	defragmenter := NewIPv6Defragmenter()
	ip := testIPv6(layers.IPProtocolIPv6Fragment)

	seen := time.Date(2024, time.March, 1, 12, 0, 0, 0, time.UTC)
	for _, piece := range pieces[:2] {
		if _, err := defragmenter.DefragIPv6WithTimestamp(ip, fragmentLayer6(testFlowID, piece), seen); err != nil {
			t.Fatalf("fragment at offset %d: %v", piece.offset, err)
		}
	}

	if discarded := defragmenter.DiscardOlderThan(seen.Add(-idle)); discarded != 0 {
		t.Fatalf("discarded %d flows that were still fresh, want 0", discarded)
	}
	if discarded := defragmenter.DiscardOlderThan(seen.Add(idle)); discarded != 1 {
		t.Fatalf("discarded %d idle flows, want 1", discarded)
	}

	out, err := defragmenter.DefragIPv6WithTimestamp(ip, fragmentLayer6(testFlowID, pieces[2]), seen.Add(2*idle))
	if err != nil {
		t.Fatalf("late fragment: %v", err)
	}
	if out != nil {
		t.Errorf("a discarded flow still produced a %d byte packet", len(out.Payload))
	}
}

// TestDefragIPv6SecurityChecks checks handcrafted fragments that would grow
// a packet past the IPv6 maximum are refused with an error.
func TestDefragIPv6SecurityChecks(t *testing.T) {
	tests := []struct {
		name        string
		offsetUnits uint16
		payloadSize int
		wantError   string
	}{
		{name: "first fragment", offsetUnits: 0, payloadSize: testFragmentSize},
		{name: "ends exactly at the maximum", offsetUnits: IPv6MaximumFragmentOffset, payloadSize: 7},
		{name: "ends one byte past the maximum", offsetUnits: IPv6MaximumFragmentOffset, payloadSize: 8, wantError: "overrun"},
		{name: "offset beyond the 13-bit field", offsetUnits: IPv6MaximumFragmentOffset + 1, payloadSize: 0, wantError: "offset too big"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			piece := &layers.IPv6Fragment{
				BaseLayer:      layers.BaseLayer{Payload: make([]byte, tt.payloadSize)},
				FragmentOffset: tt.offsetUnits,
				MoreFragments:  true,
			}
			defragmenter := NewIPv6Defragmenter()

			accepted, err := defragmenter.securityChecks(piece)
			if tt.wantError == "" {
				if !accepted || err != nil {
					t.Errorf("valid fragment refused: accepted=%v err=%v", accepted, err)
				}
				return
			}

			if accepted {
				t.Error("fragment accepted, want it refused")
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantError) {
				t.Errorf("error %v, want one mentioning %q", err, tt.wantError)
			}

			// the public entry point must refuse it too, and keep nothing
			out, err := defragmenter.DefragIPv6(testIPv6(layers.IPProtocolIPv6Fragment), piece)
			if out != nil || err == nil {
				t.Errorf("DefragIPv6 returned packet=%v err=%v, want only an error", out != nil, err)
			}
			if flows := len(defragmenter.ipFlows); flows != 0 {
				t.Errorf("refused fragment left %d flows behind, want 0", flows)
			}
		})
	}
}

// TestDefragIPv6TooManyFragments checks a flow that never completes is
// flushed once it holds the maximum number of fragments, so one sender
// cannot grow the list without bound.
func TestDefragIPv6TooManyFragments(t *testing.T) {
	defragmenter := NewIPv6Defragmenter()
	ip := testIPv6(layers.IPProtocolIPv6Fragment)
	data := make([]byte, fragmentUnit)

	next := func(index int) (*layers.IPv6, error) {
		piece := fragment{offset: uint16(index * fragmentUnit), more: true, data: data}

		return defragmenter.DefragIPv6(ip, fragmentLayer6(testFlowID, piece))
	}

	const lastAccepted = IPv6MaximumFragmentListLen - 1

	for index := 0; index < lastAccepted; index++ {
		if out, err := next(index); out != nil || err != nil {
			t.Fatalf("fragment %d: packet=%v err=%v, want neither", index, out != nil, err)
		}
	}

	out, err := next(lastAccepted)
	if out != nil {
		t.Error("an endless flow produced a packet")
	}
	if err == nil {
		t.Fatal("the fragment list reached its maximum without an error")
	}

	flow := defragmenter.ipFlows[newIPv6(ip, fragmentLayer6(testFlowID, fragment{}))]
	if flow == nil || flow.List.Len() != 0 {
		t.Error("the oversized fragment list was not flushed")
	}
}

// decodeFragment4 parses an Ethernet frame into the form the capture worker
// hands to the IPv4 defragmenter.
func decodeFragment4(t *testing.T, frame []byte, timestamp time.Time) ipv4ToDefrag {
	t.Helper()

	packet := gopacket.NewPacket(frame, layers.LayerTypeEthernet, gopacket.Default)
	ip, ok := packet.Layer(layers.LayerTypeIPv4).(*layers.IPv4)
	if !ok {
		t.Fatalf("frame holds no IPv4 layer: %v", packet.ErrorLayer())
	}

	return ipv4ToDefrag{ip: *ip, timestamp: timestamp}
}

// TestIPv4DefraggerStage checks the IPv4 stage emits one packet per complete
// fragment set, stamped with the time of the fragment that completed it, and
// nothing for a set with a hole.
func TestIPv4DefraggerStage(t *testing.T) {
	payload := testPayload(testPayloadSize)
	pieces := splitPayload(t, payload, testFragmentSize)

	tests := []struct {
		name  string
		order []int
	}{
		{name: "in order", order: []int{0, 1, 2}},
		{name: "reversed", order: []int{2, 1, 0}},
		{name: "last fragment first", order: []int{2, 0, 1}},
		{name: "duplicate fragment", order: []int{0, 1, 1, 2}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			input := make(chan ipv4ToDefrag, testChannelSize)
			output := make(chan ipv4Defragged, testChannelSize)
			startStage(t, func(ctx context.Context) error { return ipv4Defragger(ctx, input, output, testGcTime) })

			// a set with its middle missing goes first and must stay silent
			for _, index := range []int{0, 2} {
				input <- decodeFragment4(t, fragmentFrame4(t, otherFlowID, layers.IPProtocolUDP, pieces[index]), captureStart)
			}

			for position, index := range tt.order {
				frame := fragmentFrame4(t, testFlowID, layers.IPProtocolUDP, pieces[index])
				input <- decodeFragment4(t, frame, captureTime(position))
			}

			packet := receive(t, output, "the reassembled IPv4 packet")

			if packet.ip.Id != testFlowID {
				t.Fatalf("got packet %#x, want %#x: the incomplete set was emitted", packet.ip.Id, testFlowID)
			}
			if !bytes.Equal(packet.ip.Payload, payload) {
				t.Errorf("reassembled payload differs: got %d bytes, want %d", len(packet.ip.Payload), len(payload))
			}
			if packet.ip.Protocol != layers.IPProtocolUDP {
				t.Errorf("protocol %v, want UDP", packet.ip.Protocol)
			}

			wantTime := captureTime(len(tt.order) - 1)
			if !packet.timestamp.Equal(wantTime) {
				t.Errorf("timestamp %v, want that of the completing fragment %v", packet.timestamp, wantTime)
			}
		})
	}
}

// TestIPv6DefraggerStage checks the IPv6 stage emits one packet per complete
// fragment set and survives a refused fragment: an error on one flow must
// not stop reassembly for the others.
func TestIPv6DefraggerStage(t *testing.T) {
	payload := testPayload(testPayloadSize)
	pieces := splitPayload(t, payload, testFragmentSize)

	input := make(chan ipv6FragmentInfo, testChannelSize)
	output := make(chan ipv6Defragged, testChannelSize)
	startStage(t, func(ctx context.Context) error { return ipv6Defragger(ctx, input, output, testGcTime) })

	ip := testIPv6(layers.IPProtocolIPv6Fragment)

	// refused by the security checks, and a set that never completes
	oversized := layers.IPv6Fragment{FragmentOffset: IPv6MaximumFragmentOffset + 1, Identification: otherFlowID}
	input <- ipv6FragmentInfo{ip: *ip, ipFragment: oversized, timestamp: captureStart}
	input <- ipv6FragmentInfo{ip: *ip, ipFragment: *fragmentLayer6(otherFlowID, pieces[0]), timestamp: captureStart}

	order := []int{1, 2, 0}
	for position, index := range order {
		input <- ipv6FragmentInfo{ip: *ip, ipFragment: *fragmentLayer6(testFlowID, pieces[index]), timestamp: captureTime(position)}
	}

	packet := receive(t, output, "the reassembled IPv6 packet")

	if !bytes.Equal(packet.ip.Payload, payload) {
		t.Errorf("reassembled payload differs: got %d bytes, want %d", len(packet.ip.Payload), len(payload))
	}
	if packet.ip.NextHeader != layers.IPProtocolUDP {
		t.Errorf("next header %v, want UDP", packet.ip.NextHeader)
	}

	wantTime := captureTime(len(order) - 1)
	if !packet.timestamp.Equal(wantTime) {
		t.Errorf("timestamp %v, want that of the completing fragment %v", packet.timestamp, wantTime)
	}
}
