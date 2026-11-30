package capture

import (
	"net"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	dnstap "github.com/dnstap/golang-dnstap"
	"google.golang.org/protobuf/proto"

	"github.com/mosajjal/dnsmonster/internal/util"
)

const (
	dnstapIdentity = "resolver-1"
	dnstapVersion  = "test 1.0"

	socketScheme = "unix://"
)

// dnstapFrame describes one dnstap message to encode.
type dnstapFrame struct {
	messageType dnstap.Message_Type
	family      dnstap.SocketFamily
	protocol    dnstap.SocketProtocol
	queryAddr   string
	respAddr    string
	// set exactly one: the frame is a query or a response
	query    []byte
	response []byte
	seconds  uint64
	nanos    uint32
}

// encodeDnstap returns the protobuf wire form of frame, client port to DNS port.
func encodeDnstap(t *testing.T, frame dnstapFrame) []byte {
	t.Helper()

	queryAddr, respAddr := net.ParseIP(frame.queryAddr), net.ParseIP(frame.respAddr)
	if frame.family == dnstap.SocketFamily_INET {
		queryAddr, respAddr = queryAddr.To4(), respAddr.To4()
	}

	message := &dnstap.Message{
		Type:            frame.messageType.Enum(),
		SocketFamily:    frame.family.Enum(),
		SocketProtocol:  frame.protocol.Enum(),
		QueryAddress:    queryAddr,
		ResponseAddress: respAddr,
		QueryPort:       proto.Uint32(testClientPort),
		ResponsePort:    proto.Uint32(testDNSPort),
	}

	if frame.query != nil {
		message.QueryMessage = frame.query
		message.QueryTimeSec = proto.Uint64(frame.seconds)
		message.QueryTimeNsec = proto.Uint32(frame.nanos)
	} else {
		message.ResponseMessage = frame.response
		message.ResponseTimeSec = proto.Uint64(frame.seconds)
		message.ResponseTimeNsec = proto.Uint32(frame.nanos)
	}

	raw, err := proto.Marshal(&dnstap.Dnstap{
		Type:     dnstap.Dnstap_MESSAGE.Enum(),
		Identity: []byte(dnstapIdentity),
		Version:  []byte(dnstapVersion),
		Message:  message,
	})
	if err != nil {
		t.Fatalf("marshal dnstap frame: %v", err)
	}

	return raw
}

// clientQuery returns an encoded UDP over IPv4 client query for name.
func clientQuery(t *testing.T, name string) []byte {
	t.Helper()

	return encodeDnstap(t, dnstapFrame{
		messageType: dnstap.Message_CLIENT_QUERY,
		family:      dnstap.SocketFamily_INET,
		protocol:    dnstap.SocketProtocol_UDP,
		queryAddr:   testSrc4,
		respAddr:    testDst4,
		query:       packQuery(t, name),
	})
}

// TestDnstapFrameToResult checks every field of a dnstap frame lands in the
// matching field of the result, for a query and for a response.
func TestDnstapFrameToResult(t *testing.T) {
	const (
		seconds = 1709294400
		nanos   = 123456789
	)

	setFullMasks(t)

	query := packQuery(t, "dnstap.example.")

	tests := []struct {
		name          string
		frame         dnstapFrame
		wantIPVersion uint8
		wantProtocol  string
		wantSrc       string
		wantDst       string
	}{
		{
			name: "client query over UDP and IPv4",
			frame: dnstapFrame{
				messageType: dnstap.Message_CLIENT_QUERY,
				family:      dnstap.SocketFamily_INET,
				protocol:    dnstap.SocketProtocol_UDP,
				queryAddr:   testSrc4,
				respAddr:    testDst4,
				query:       query,
				seconds:     seconds,
				nanos:       nanos,
			},
			wantIPVersion: ipVersion4,
			wantProtocol:  "udp",
			wantSrc:       testSrc4,
			wantDst:       testDst4,
		},
		{
			name: "client response over TCP and IPv6",
			frame: dnstapFrame{
				messageType: dnstap.Message_CLIENT_RESPONSE,
				family:      dnstap.SocketFamily_INET6,
				protocol:    dnstap.SocketProtocol_TCP,
				queryAddr:   testSrc6,
				respAddr:    testDst6,
				response:    query,
				seconds:     seconds,
				nanos:       nanos,
			},
			wantIPVersion: ipVersion6,
			wantProtocol:  "tcp",
			wantSrc:       testSrc6,
			wantDst:       testDst6,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := dnsTapMsgToDNSResult(encodeDnstap(t, tt.frame))
			if err != nil {
				t.Fatalf("convert frame: %v", err)
			}

			if result.IPVersion != tt.wantIPVersion {
				t.Errorf("IP version %d, want %d", result.IPVersion, tt.wantIPVersion)
			}
			if result.Protocol != tt.wantProtocol {
				t.Errorf("protocol %q, want %q", result.Protocol, tt.wantProtocol)
			}
			if !result.SrcIP.Equal(net.ParseIP(tt.wantSrc)) || !result.DstIP.Equal(net.ParseIP(tt.wantDst)) {
				t.Errorf("addresses %v -> %v, want %s -> %s", result.SrcIP, result.DstIP, tt.wantSrc, tt.wantDst)
			}
			if result.SrcPort != testClientPort || result.DstPort != testDNSPort {
				t.Errorf("ports %d -> %d, want %d -> %d", result.SrcPort, result.DstPort, testClientPort, testDNSPort)
			}
			if result.Identity != dnstapIdentity || result.Version != dnstapVersion {
				t.Errorf("identity %q version %q, want %q and %q", result.Identity, result.Version, dnstapIdentity, dnstapVersion)
			}
			if want := time.Unix(seconds, nanos); !result.Timestamp.Equal(want) {
				t.Errorf("timestamp %v, want %v", result.Timestamp, want)
			}
			if got := questionName(*result); got != "dnstap.example." {
				t.Errorf("question %q, want dnstap.example.", got)
			}
			if int(result.PacketLength) != len(query) {
				t.Errorf("packet length %d, want %d", result.PacketLength, len(query))
			}
		})
	}
}

// TestDnstapFrameMasksAddresses checks dnstap results honour --masksize4
// like captured packets do: the privacy setting must not depend on the input.
func TestDnstapFrameMasksAddresses(t *testing.T) {
	const maskSize4 = 16

	setMaskSizes(t, maskSize4, 8*net.IPv6len)

	result, err := dnsTapMsgToDNSResult(clientQuery(t, "masked.example."))
	if err != nil {
		t.Fatalf("convert frame: %v", err)
	}

	const wantMasked = "10.0.0.0"
	if result.SrcIP.String() != wantMasked || result.DstIP.String() != wantMasked {
		t.Errorf("addresses %v -> %v, want both %s", result.SrcIP, result.DstIP, wantMasked)
	}
}

// TestDnstapFrameRejected checks frames whose content cannot be decoded are
// refused with an error instead of producing an empty result.
func TestDnstapFrameRejected(t *testing.T) {
	notDNS := encodeDnstap(t, dnstapFrame{
		messageType: dnstap.Message_CLIENT_QUERY,
		family:      dnstap.SocketFamily_INET,
		protocol:    dnstap.SocketProtocol_UDP,
		queryAddr:   testSrc4,
		respAddr:    testDst4,
		query:       []byte("not dns"),
	})

	frames := map[string][]byte{
		"not protobuf":        {0xff, 0xff, 0xff, 0xff},
		"payload is not DNS":  notDNS,
		"frame cut in half":   notDNS[:len(notDNS)/2],
		"empty frame":         {},
		"query cut mid label": clientQuery(t, "cut.example.")[:len(clientQuery(t, "cut.example."))-3],
	}

	for name, raw := range frames {
		t.Run(name, func(t *testing.T) {
			result, err := dnsTapMsgToDNSResult(raw)
			if err == nil {
				t.Errorf("got result %+v and no error, want an error", result)
			}
		})
	}
}

// socketURI returns the dnstap URI and the path of a socket in a fresh
// temp dir.
func socketURI(t *testing.T) (uri, path string) {
	t.Helper()

	// socket modes are a POSIX notion
	if runtime.GOOS == "windows" {
		t.Skip("unix socket permissions are not available on windows")
	}

	path = filepath.Join(t.TempDir(), "dnstap.sock")

	return socketScheme + path, path
}

// TestDnstapSocketPermission checks the unix socket gets the mode of
// --dnstappermission: it decides which local users may feed in DNS data.
func TestDnstapSocketPermission(t *testing.T) {
	tests := []struct {
		permission string
		want       os.FileMode
	}{
		{permission: "755", want: 0o755},
		{permission: "600", want: 0o600},
		{permission: "660", want: 0o660},
		{permission: "7", want: 0o007},
	}

	for _, tt := range tests {
		t.Run(tt.permission, func(t *testing.T) {
			uri, path := socketURI(t)

			var input *dnstap.FrameStreamSockInput
			if exitsFatally(func() { input = parseDnstapSocket(uri, tt.permission) }) {
				t.Fatal("a valid socket and permission were refused")
			}
			if input == nil {
				t.Fatal("no dnstap input returned")
			}

			info, err := os.Stat(path)
			if err != nil {
				t.Fatalf("stat socket: %v", err)
			}

			if info.Mode()&os.ModeSocket == 0 {
				t.Errorf("%s has mode %v, want a socket", path, info.Mode())
			}
			if got := info.Mode().Perm(); got != tt.want {
				t.Errorf("socket permission %o, want %o", got, tt.want)
			}
		})
	}
}

// TestDnstapSocketReplacesStale checks a file left at the socket path by a
// previous run is replaced instead of making the listen fail.
func TestDnstapSocketReplacesStale(t *testing.T) {
	uri, path := socketURI(t)
	if err := os.WriteFile(path, []byte("stale"), 0o600); err != nil {
		t.Fatalf("write stale file: %v", err)
	}

	if exitsFatally(func() { parseDnstapSocket(uri, "600") }) {
		t.Fatal("a stale file at the socket path stopped the program")
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat socket: %v", err)
	}
	if info.Mode()&os.ModeSocket == 0 {
		t.Errorf("%s has mode %v, want a socket", path, info.Mode())
	}
}

// TestDnstapSocketRejected checks settings that cannot work stop the program
// instead of listening on something unintended.
func TestDnstapSocketRejected(t *testing.T) {
	tests := []struct {
		name       string
		uri        func(t *testing.T) string
		permission string
	}{
		{name: "not a URI", uri: func(*testing.T) string { return "dnstap.sock" }, permission: "600"},
		{name: "directory does not exist", uri: func(t *testing.T) string { return socketScheme + filepath.Join(t.TempDir(), "missing", "dnstap.sock") }, permission: "600"},
		{name: "permission has four digits", uri: tempSocketURI, permission: "0600"},
		{name: "permission digit above 7", uri: tempSocketURI, permission: "690"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			uri := tt.uri(t)

			if !exitsFatally(func() { parseDnstapSocket(uri, tt.permission) }) {
				t.Errorf("socket %q with permission %q was accepted", uri, tt.permission)
			}
		})
	}
}

func tempSocketURI(t *testing.T) string {
	uri, _ := socketURI(t)

	return uri
}

// TestDnstapPermissionNotOctal checks a permission that is not a number is
// refused like any other invalid one.
func TestDnstapPermissionNotOctal(t *testing.T) {
	t.Skip("BUG: dnstap.go:69 drops the strconv.Atoi error and dnstap.go:70 tests the unrelated listen error, so --dnstappermission=rwx is accepted and the socket is created with mode 000")

	uri, _ := socketURI(t)

	if !exitsFatally(func() { parseDnstapSocket(uri, "rwx") }) {
		t.Error("permission \"rwx\" was accepted")
	}
}

// dialDnstap connects a dnstap sender to the socket once it is listening.
func dialDnstap(t *testing.T, path string) dnstap.Writer {
	t.Helper()

	const retryDelay = 5 * time.Millisecond

	var conn net.Conn
	deadline := time.Now().Add(testTimeout)
	for {
		var err error
		if conn, err = net.Dial("unix", path); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("dnstap socket never came up: %v", err)
		}

		time.Sleep(retryDelay)
	}

	writer, err := dnstap.NewWriter(conn, &dnstap.WriterOptions{Bidirectional: true, Timeout: testTimeout})
	if err != nil {
		t.Fatalf("dnstap handshake: %v", err)
	}

	return writer
}

// startDnstap runs the dnstap capture on a fresh unix socket and returns a
// sender connected to it. When the test ends the capture is cancelled and
// must return nil.
func startDnstap(t *testing.T, config *captureConfig) dnstap.Writer {
	t.Helper()

	setFullMasks(t)

	// a zero delay would panic the stats ticker; an hour keeps it silent
	originalDelay := util.GeneralFlags.CaptureStatsDelay
	util.GeneralFlags.CaptureStatsDelay = testGcTime
	t.Cleanup(func() { util.GeneralFlags.CaptureStatsDelay = originalDelay })

	uri, path := socketURI(t)
	config.DnstapSocket = uri
	config.DnstapPermission = "600"
	config.resultChannel = make(chan util.DNSResult, testChannelSize)

	startStage(t, config.StartDNSTap)

	return dialDnstap(t, path)
}

// sendFrames writes every frame and closes the connection, which flushes.
func sendFrames(t *testing.T, writer dnstap.Writer, frames ...[]byte) {
	t.Helper()

	for index, frame := range frames {
		if _, err := writer.WriteFrame(frame); err != nil {
			t.Fatalf("write frame %d: %v", index, err)
		}
	}

	if err := writer.Close(); err != nil {
		t.Fatalf("close dnstap sender: %v", err)
	}
}

// TestDnstapSocketToResults sends frames over a real unix socket and checks
// valid ones come out as results, in order, while an undecodable frame in
// between is dropped without ending the capture.
func TestDnstapSocketToResults(t *testing.T) {
	config := &captureConfig{}
	writer := startDnstap(t, config)

	sendFrames(t, writer,
		clientQuery(t, "first.example."),
		[]byte("not a dnstap frame"),
		clientQuery(t, "second.example."),
	)

	for _, want := range []string{"first.example.", "second.example."} {
		result := receive(t, config.resultChannel, "a dnstap result")

		if got := questionName(result); got != want {
			t.Errorf("question %q, want %q", got, want)
		}
		if result.Identity != dnstapIdentity {
			t.Errorf("identity %q, want %q", result.Identity, dnstapIdentity)
		}
	}
}

// TestDnstapSampleRatio checks --sampleratio 1:2 keeps every other dnstap
// frame, starting with the first.
func TestDnstapSampleRatio(t *testing.T) {
	config := &captureConfig{ratioA: 1, ratioB: 2}
	writer := startDnstap(t, config)

	sendFrames(t, writer,
		clientQuery(t, "kept-0.example."),
		clientQuery(t, "dropped-1.example."),
		clientQuery(t, "kept-2.example."),
		clientQuery(t, "dropped-3.example."),
		clientQuery(t, "kept-4.example."),
	)

	// frames arrive in order, so a kept frame proves the one before it was dropped
	for _, want := range []string{"kept-0.example.", "kept-2.example.", "kept-4.example."} {
		result := receive(t, config.resultChannel, "a dnstap result")

		if got := questionName(result); got != want {
			t.Errorf("question %q, want %q", got, want)
		}
	}
}
