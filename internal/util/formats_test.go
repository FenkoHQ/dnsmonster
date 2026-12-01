package util

import (
	"bytes"
	"encoding/gob"
	"net"
	"reflect"
	"strings"
	"testing"
	"time"

	mkdns "github.com/miekg/dns"
)

const (
	fmtTestName     = "example.org."
	fmtTestSrcIP    = "192.0.2.1"
	fmtTestDstIP    = "2001:db8::53"
	fmtTestIdentity = "sensor-1"
	fmtTestVersion  = "v1.2.3"
)

// newFormatResult builds a result with every field set, so a marshaller that
// drops one is caught.
func newFormatResult(t *testing.T) DNSResult {
	t.Helper()

	msg := mkdns.Msg{}
	msg.SetQuestion(fmtTestName, mkdns.TypeMX)
	msg.Response = true

	rr, err := mkdns.NewRR(fmtTestName + " 60 IN MX 10 mail." + fmtTestName)
	if err != nil {
		t.Fatalf("NewRR: %v", err)
	}
	msg.Answer = append(msg.Answer, rr)

	return DNSResult{
		Timestamp:    time.Unix(1700000000, 500).UTC(),
		DNS:          msg,
		IPVersion:    6,
		SrcIP:        net.ParseIP(fmtTestSrcIP),
		SrcPort:      40000,
		DstIP:        net.ParseIP(fmtTestDstIP),
		DstPort:      53,
		Protocol:     "tcp",
		PacketLength: 77,
		Identity:     fmtTestIdentity,
		Version:      fmtTestVersion,
	}
}

// A user template must be rendered against the result's own fields.
func TestGoTemplateMarshal(t *testing.T) {
	tests := []struct {
		name     string
		template string
		want     string
	}{
		{"plain fields", "{{.SrcIP}} {{.Protocol}} {{.PacketLength}}", fmtTestSrcIP + " tcp 77"},
		{"nested question", "{{(index .DNS.Question 0).Name}}", fmtTestName},
		{"literal only", "static", "static"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out := goTemplateOutput{RawTemplate: tt.template}

			header, err := out.Init()
			if err != nil || header != "" {
				t.Fatalf("Init() = %q, %v, want empty header and no error", header, err)
			}

			if got := string(out.Marshal(newFormatResult(t))); got != tt.want {
				t.Errorf("Marshal() = %q, want %q", got, tt.want)
			}
		})
	}
}

// A template that does not parse must be rejected at startup, both directly
// and through the format lookup every output uses.
func TestGoTemplateInitInvalid(t *testing.T) {
	const broken = "{{.SrcIP"

	out := goTemplateOutput{RawTemplate: broken}
	if _, err := out.Init(); err == nil {
		t.Error("Init() accepted an unterminated action")
	}

	if _, _, err := OutputFormatToMarshaller("gotemplate", broken); err == nil {
		t.Error("OutputFormatToMarshaller() accepted an unterminated action")
	}
}

// A template naming a field DNSResult lacks parses fine and only fails when
// executed. Marshal reports that as nil so the output writes nothing.
func TestGoTemplateExecError(t *testing.T) {
	out := goTemplateOutput{RawTemplate: "{{.NoSuchField}}"}
	if _, err := out.Init(); err != nil {
		t.Fatalf("Init(): %v", err)
	}

	if got := out.Marshal(newFormatResult(t)); got != nil {
		t.Errorf("Marshal() = %q, want nil", got)
	}
}

// The gob payload is consumed by other programs, so decoding it must give
// back every field and a DNS message that unpacks to the original.
func TestGobMarshal(t *testing.T) {
	out := gobOutput{}

	header, err := out.Init()
	if err != nil || header != "" {
		t.Fatalf("Init() = %q, %v, want empty header and no error", header, err)
	}

	want := newFormatResult(t)

	var got DNSResultBinary
	if err := gob.NewDecoder(bytes.NewReader(out.Marshal(want))).Decode(&got); err != nil {
		t.Fatalf("decoding gob: %v", err)
	}

	if !got.Timestamp.Equal(want.Timestamp) {
		t.Errorf("Timestamp = %v, want %v", got.Timestamp, want.Timestamp)
	}
	if !got.SrcIP.Equal(want.SrcIP) || !got.DstIP.Equal(want.DstIP) {
		t.Errorf("IPs = %v -> %v, want %v -> %v", got.SrcIP, got.DstIP, want.SrcIP, want.DstIP)
	}

	gotScalars := []any{got.IPVersion, got.SrcPort, got.DstPort, got.Protocol, got.PacketLength, got.Identity, got.Version}
	wantScalars := []any{want.IPVersion, want.SrcPort, want.DstPort, want.Protocol, want.PacketLength, want.Identity, want.Version}
	if !reflect.DeepEqual(gotScalars, wantScalars) {
		t.Errorf("scalar fields = %v, want %v", gotScalars, wantScalars)
	}

	var msg mkdns.Msg
	if err := msg.Unpack(got.DNS); err != nil {
		t.Fatalf("unpacking DNS bytes: %v", err)
	}
	if !reflect.DeepEqual(msg.Question, want.DNS.Question) {
		t.Errorf("Question = %+v, want %+v", msg.Question, want.DNS.Question)
	}
	if len(msg.Answer) != 1 || !mkdns.IsDuplicate(msg.Answer[0], want.DNS.Answer[0]) {
		t.Errorf("Answer = %v, want %v", msg.Answer, want.DNS.Answer)
	}
}

// Only "csv" advertises a header line. The other formats must return none,
// or file outputs would write a stray first line.
func TestFormatHeaders(t *testing.T) {
	tests := []struct {
		format     string
		wantHeader bool
	}{
		{"csv", true},
		{"csv_no_header", false},
		{"json", false},
		{"json-ocsf", false},
		{"gob", false},
		{"gotemplate", false},
	}

	for _, tt := range tests {
		t.Run(tt.format, func(t *testing.T) {
			marshaller, header, err := OutputFormatToMarshaller(tt.format, "{{.Protocol}}")
			if err != nil {
				t.Fatalf("OutputFormatToMarshaller(): %v", err)
			}

			if (header != "") != tt.wantHeader {
				t.Errorf("header = %q, wantHeader %v", header, tt.wantHeader)
			}
			if len(marshaller.Marshal(newFormatResult(t))) == 0 {
				t.Error("Marshal() returned nothing for a complete result")
			}
		})
	}
}

// The JSON-OCSF format name must select the OCSF marshaller, not plain JSON.
func TestFormatOCSFSelected(t *testing.T) {
	marshaller, _, err := OutputFormatToMarshaller("json-ocsf", "")
	if err != nil {
		t.Fatalf("OutputFormatToMarshaller(): %v", err)
	}

	got := string(marshaller.Marshal(newFormatResult(t)))
	if !strings.Contains(got, `"class_uid":4003`) {
		t.Errorf("output lacks the OCSF class_uid: %s", got)
	}
}
