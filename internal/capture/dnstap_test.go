package capture

import (
	"testing"

	dnstap "github.com/dnstap/golang-dnstap"
	"google.golang.org/protobuf/proto"
)

// TestDnstapIncompleteFrame checks frames missing optional protobuf fields
// are rejected or decoded, never dereferenced blindly: any dnstap sender
// could otherwise crash the process.
func TestDnstapIncompleteFrame(t *testing.T) {
	messageType := dnstap.Dnstap_MESSAGE
	clientQuery := dnstap.Message_CLIENT_QUERY

	frames := map[string]*dnstap.Dnstap{
		"no message":       {Type: &messageType},
		"no socket family": {Type: &messageType, Message: &dnstap.Message{Type: &clientQuery}},
	}

	for name, frame := range frames {
		t.Run(name, func(t *testing.T) {
			raw, err := proto.Marshal(frame)
			if err != nil {
				t.Fatalf("Failed to marshal frame: %v", err)
			}

			// neither frame carries a DNS payload, so both must be refused
			if _, err := dnsTapMsgToDNSResult(raw); err == nil {
				t.Error("expected an error for an incomplete frame, got nil")
			}
		})
	}
}
