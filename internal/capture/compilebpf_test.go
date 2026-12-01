//go:build !nolibpcap && !nocgo

package capture

import (
	"testing"

	"github.com/gopacket/gopacket/layers"
	"golang.org/x/net/bpf"
)

// runFilter compiles a tcpdump expression and runs it over frame, reporting
// whether the filter keeps the frame.
func runFilter(t *testing.T, expression string, frame []byte) bool {
	t.Helper()

	raw := tcpdumpToPcapgoBpf(expression)
	if len(raw) == 0 {
		t.Fatalf("filter %q compiled to nothing", expression)
	}

	program := make([]bpf.Instruction, 0, len(raw))
	for _, instruction := range raw {
		program = append(program, instruction.Disassemble())
	}

	vm, err := bpf.NewVM(program)
	if err != nil {
		t.Fatalf("filter %q is not a valid BPF program: %v", expression, err)
	}

	kept, err := vm.Run(frame)
	if err != nil {
		t.Fatalf("run filter %q: %v", expression, err)
	}

	return kept > 0
}

// TestCompiledFilterMatches checks the compiled bytecode keeps and drops the
// same Ethernet frames tcpdump would, by running it in a BPF VM. The default
// --filter is included: it decides what the capture ever sees.
func TestCompiledFilterMatches(t *testing.T) {
	const defaultFilter = "((ip and (ip[9] == 6 or ip[9] == 17)) or (ip6 and (ip6[6] == 17 or ip6[6] == 6 or ip6[6] == 44)))"

	query := packQuery(t, "filter.example.")
	dns4 := udpFrame(t, ipVersion4, testDNSPort, query)
	dns6 := udpFrame(t, ipVersion6, testDNSPort, query)
	other4 := udpFrame(t, ipVersion4, testOtherPort, query)
	fragment6 := fragmentFrame6(t, testFlowID, layers.IPProtocolUDP, fragment{more: true, data: query})

	// the EtherType is all the filter looks at; serializing pads the frame
	arp := serialize(t, testEthernet(layers.EthernetTypeARP))

	tests := []struct {
		name       string
		expression string
		frame      []byte
		wantKept   bool
	}{
		{name: "udp port 53 keeps IPv4 DNS", expression: "udp port 53", frame: dns4, wantKept: true},
		{name: "udp port 53 keeps IPv6 DNS", expression: "udp port 53", frame: dns6, wantKept: true},
		{name: "udp port 53 drops another port", expression: "udp port 53", frame: other4, wantKept: false},
		{name: "tcp drops UDP", expression: "tcp", frame: dns4, wantKept: false},
		{name: "ip6 drops IPv4", expression: "ip6", frame: dns4, wantKept: false},
		{name: "default keeps IPv4 UDP", expression: defaultFilter, frame: dns4, wantKept: true},
		{name: "default keeps IPv6 UDP", expression: defaultFilter, frame: dns6, wantKept: true},
		{name: "default keeps IPv6 fragments", expression: defaultFilter, frame: fragment6, wantKept: true},
		{name: "default drops ARP", expression: defaultFilter, frame: arp, wantKept: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if kept := runFilter(t, tt.expression, tt.frame); kept != tt.wantKept {
				t.Errorf("filter %q kept=%v, want %v", tt.expression, kept, tt.wantKept)
			}
		})
	}
}

// TestCompiledFilterInvalid checks a filter that does not compile yields nil,
// which callers read as "apply no filter".
func TestCompiledFilterInvalid(t *testing.T) {
	expressions := []string{"this is not a filter", "udp port", "((ip"}

	for _, expression := range expressions {
		t.Run(expression, func(t *testing.T) {
			if program := tcpdumpToPcapgoBpf(expression); program != nil {
				t.Errorf("got %d instructions for an invalid filter, want nil", len(program))
			}
		})
	}
}
