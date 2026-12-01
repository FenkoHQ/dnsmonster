/* {{{ Copyright (C) 2022 Ali Mosajjal
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>. }}} */

package output

import (
	"bufio"
	"compress/gzip"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	flags "github.com/jessevdk/go-flags"
	mkdns "github.com/miekg/dns"
	"github.com/mosajjal/dnsmonster/internal/util"
	pb "github.com/mosajjal/dnsmonster/proto"
	"github.com/parquet-go/parquet-go"
	metrics "github.com/rcrowley/go-metrics"
	"github.com/segmentio/kafka-go"
	"github.com/segmentio/kafka-go/sasl/plain"
	"google.golang.org/protobuf/proto"
)

const (
	testQuery   = "example.com."
	testTimeout = 5 * time.Second

	outputAll = 1 // output type that applies no domain filter
)

// testResult builds a query for name as the capture stage would hand it over.
func testResult(name string) util.DNSResult {
	msg := mkdns.Msg{}
	msg.SetQuestion(name, mkdns.TypeA)

	return util.DNSResult{
		Timestamp:    time.Unix(1700000000, 0).UTC(),
		DNS:          msg,
		IPVersion:    4,
		SrcIP:        net.IPv4(10, 0, 0, 1),
		SrcPort:      5353,
		DstIP:        net.IPv4(10, 0, 0, 2),
		DstPort:      53,
		Protocol:     "udp",
		PacketLength: 35,
	}
}

func jsonMarshaller(t *testing.T) util.OutputMarshaller {
	t.Helper()

	marshaller, _, err := util.OutputFormatToMarshaller("json", "")
	if err != nil {
		t.Fatalf("building the json marshaller: %v", err)
	}
	return marshaller
}

// counterDelta reports how much a metric grew since the call. The registry is
// global, so tests compare growth instead of absolute values.
func counterDelta(name string) func() int64 {
	counter := metrics.GetOrRegisterCounter(name, metrics.DefaultRegistry)
	before := counter.Count()

	return func() int64 {
		return counter.Count() - before
	}
}

// startWorker runs a worker and returns a function that stops it and waits for
// it to return, which is when its shutdown flush has finished.
func startWorker(t *testing.T, run func(context.Context)) func() {
	t.Helper()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		run(ctx)
	}()

	return func() {
		cancel()
		select {
		case <-done:
		case <-time.After(testTimeout):
			t.Fatal("worker did not stop")
		}
	}
}

// send hands results over an unbuffered queue. When it returns the worker has
// taken every result, so stopping the worker afterwards cannot race with them.
func send(t *testing.T, queue chan util.DNSResult, count int) {
	t.Helper()

	for i := 0; i < count; i++ {
		select {
		case queue <- testResult(testQuery):
		case <-time.After(testTimeout):
			t.Fatalf("worker did not take result %d", i)
		}
	}
}

// setGeneralFlag changes a global flag for one test.
func setGeneralFlag[T any](t *testing.T, flag *T, value T) {
	t.Helper()

	previous := *flag
	*flag = value
	t.Cleanup(func() { *flag = previous })
}

// received is one request a fake backend got.
type received struct {
	method string
	path   string
	query  string
	header http.Header
	body   string
}

// backend is a fake HTTP service that records what the outputs send to it.
type backend struct {
	*httptest.Server

	mu       sync.Mutex
	requests []received
}

// newBackend starts a fake service. reply decides the response; nil answers
// every request with 200.
func newBackend(t *testing.T, reply func(http.ResponseWriter, received)) *backend {
	t.Helper()

	b := &backend{}
	b.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body io.Reader = r.Body
		if r.Header.Get("Content-Encoding") == "gzip" {
			unzipped, err := gzip.NewReader(r.Body)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			body = unzipped
		}
		raw, _ := io.ReadAll(body)

		got := received{method: r.Method, path: r.URL.Path, query: r.URL.RawQuery, header: r.Header.Clone(), body: string(raw)}
		b.mu.Lock()
		b.requests = append(b.requests, got)
		b.mu.Unlock()

		if reply != nil {
			reply(w, got)
		}
	}))
	t.Cleanup(b.Close)

	return b
}

// matching returns the recorded requests with the given method and path.
func (b *backend) matching(method, path string) []received {
	b.mu.Lock()
	defer b.mu.Unlock()

	var out []received
	for _, r := range b.requests {
		if r.method == method && r.path == path {
			out = append(out, r)
		}
	}
	return out
}

func newZinc(t *testing.T, endpoint string, batchSize uint) zincConfig {
	return zincConfig{
		ZincOutputType:     outputAll,
		ZincOutputIndex:    "dns",
		ZincOutputEndpoint: endpoint,
		ZincOutputUsername: "admin",
		ZincOutputpassword: "secret",
		ZincBatchSize:      batchSize,
		ZincBatchDelay:     time.Hour,
		ZincTimeout:        testTimeout,
		outputChannel:      make(chan util.DNSResult),
		outputMarshaller:   jsonMarshaller(t),
		closeChannel:       make(chan bool),
	}
}

// A full batch is posted at once as bulk NDJSON: an index line, then the record.
func TestZincBatchesBySize(t *testing.T) {
	const batchSize, results = 2, 4

	server := newBackend(t, nil)
	config := newZinc(t, server.URL, batchSize)
	sent := counterDelta("zincSent")

	stop := startWorker(t, config.Output)
	send(t, config.outputChannel, results)
	stop()

	posts := server.matching(http.MethodPost, "/")
	if len(posts) != results/batchSize {
		t.Fatalf("got %d bulk requests, want %d", len(posts), results/batchSize)
	}

	for _, post := range posts {
		lines := strings.Split(strings.TrimSpace(post.body), "\n")
		if len(lines) != 2*batchSize {
			t.Fatalf("bulk body has %d lines, want %d", len(lines), 2*batchSize)
		}
		if !strings.Contains(lines[0], `"_index" : "dns"`) {
			t.Errorf("first line is not an index action: %s", lines[0])
		}
		if !strings.Contains(lines[1], testQuery) {
			t.Errorf("record does not carry the query: %s", lines[1])
		}

		user, pass, ok := (&http.Request{Header: post.header}).BasicAuth()
		if !ok || user != "admin" || pass != "secret" {
			t.Errorf("basic auth = %q/%q, want admin/secret", user, pass)
		}
	}

	if got := sent(); got != results {
		t.Errorf("zincSent grew by %d, want %d", got, results)
	}
}

// Results short of a full batch must still be delivered when the process stops.
func TestZincFlushesOnShutdown(t *testing.T) {
	const results = 3

	server := newBackend(t, nil)
	config := newZinc(t, server.URL, 1000)

	stop := startWorker(t, config.Output)
	send(t, config.outputChannel, results)

	if got := len(server.matching(http.MethodPost, "/")); got != 0 {
		t.Fatalf("%d requests sent before the batch filled or the worker stopped", got)
	}
	stop()

	posts := server.matching(http.MethodPost, "/")
	if len(posts) != 1 {
		t.Fatalf("got %d requests on shutdown, want 1", len(posts))
	}
	if got := strings.Count(posts[0].body, testQuery); got != results {
		t.Errorf("shutdown flush carried %d records, want %d", got, results)
	}
}

// A rejected batch is counted as failed, not as sent.
func TestZincCountsFailedBatch(t *testing.T) {
	const results = 2

	server := newBackend(t, func(w http.ResponseWriter, _ received) {
		w.WriteHeader(http.StatusInternalServerError)
	})
	config := newZinc(t, server.URL, results)
	sent, failed := counterDelta("zincSent"), counterDelta("zincFailed")

	stop := startWorker(t, config.Output)
	send(t, config.outputChannel, results)
	stop()

	if sent() != 0 || failed() != results {
		t.Errorf("sent=%d failed=%d, want 0 and %d", sent(), failed(), results)
	}
}

// --packetlimit caps a batch; what does not fit is dropped and counted.
func TestZincPacketLimit(t *testing.T) {
	const limit, results = 2, 5

	setGeneralFlag(t, &util.GeneralFlags.PacketLimit, limit)
	server := newBackend(t, nil)
	config := newZinc(t, server.URL, 1000)
	dropped := counterDelta("zincDropped")

	stop := startWorker(t, config.Output)
	send(t, config.outputChannel, results)
	stop()

	posts := server.matching(http.MethodPost, "/")
	if len(posts) != 1 {
		t.Fatalf("got %d requests, want 1", len(posts))
	}
	if got := strings.Count(posts[0].body, testQuery); got != limit {
		t.Errorf("batch carried %d records, want the limit of %d", got, limit)
	}
	if got := dropped(); got != results-limit {
		t.Errorf("zincDropped grew by %d, want %d", got, results-limit)
	}
}

// The signature is an HMAC-SHA256 over a fixed layout that Azure recomputes;
// one wrong byte and every batch is rejected.
func TestSentinelSignature(t *testing.T) {
	key := []byte("shared-key")
	config := sentinelConfig{
		SentinelOutputSharedKey:  base64.StdEncoding.EncodeToString(key),
		SentinelOutputCustomerID: "workspace",
	}
	elements := signatureElements{
		Date:          "Mon, 02 Jan 2006 15:04:05 GMT",
		ContentLength: 42,
		Method:        "POST",
		ContentType:   "application/json",
		Resource:      "/api/logs",
	}

	got, err := config.BuildSignature(elements)
	if err != nil {
		t.Fatalf("BuildSignature: %v", err)
	}

	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("POST\n42\napplication/json\nx-ms-date:Mon, 02 Jan 2006 15:04:05 GMT\n/api/logs"))
	want := "SharedKey workspace:" + base64.StdEncoding.EncodeToString(mac.Sum(nil))
	if got != want {
		t.Errorf("signature = %q, want %q", got, want)
	}

	config.SentinelOutputSharedKey = "not base64!"
	if _, err := config.BuildSignature(elements); err == nil {
		t.Error("a shared key that is not base64 must be rejected")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// captureSentinel reroutes the shared HTTP client, because the Sentinel
// endpoint is a fixed Azure hostname. It returns the requests it saw.
func captureSentinel(t *testing.T, status int) func() []received {
	t.Helper()

	var mu sync.Mutex
	var seen []received

	previous := httpClient.Transport
	httpClient.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		body, _ := io.ReadAll(r.Body)

		mu.Lock()
		seen = append(seen, received{method: r.Method, path: r.URL.Host + r.URL.Path, header: r.Header.Clone(), body: string(body)})
		mu.Unlock()

		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader("")), Header: http.Header{}}, nil
	})
	t.Cleanup(func() { httpClient.Transport = previous })

	return func() []received {
		mu.Lock()
		defer mu.Unlock()
		return append([]received(nil), seen...)
	}
}

func newSentinel(t *testing.T, batchSize uint) sentinelConfig {
	return sentinelConfig{
		SentinelOutputType:       outputAll,
		SentinelOutputSharedKey:  base64.StdEncoding.EncodeToString([]byte("shared-key")),
		SentinelOutputCustomerID: "workspace",
		SentinelOutputLogType:    "dnsmonster",
		SentinelBatchSize:        batchSize,
		outputChannel:            make(chan util.DNSResult),
		outputMarshaller:         jsonMarshaller(t),
		closeChannel:             make(chan bool),
	}
}

// A batch goes to the workspace's own host as one JSON array, signed and
// labelled with the log type.
func TestSentinelSendsBatch(t *testing.T) {
	const batchSize, results = 2, 3

	requests := captureSentinel(t, http.StatusOK)
	config := newSentinel(t, batchSize)
	sent := counterDelta("sentinelSentToOutput")

	stop := startWorker(t, config.Output)
	send(t, config.outputChannel, results)
	stop()

	// one full batch, then the remainder on shutdown
	got := requests()
	if len(got) != 2 {
		t.Fatalf("got %d requests, want 2", len(got))
	}

	wantSizes := []int{batchSize, results - batchSize}
	for i, request := range got {
		if request.path != "workspace.ods.opinsights.azure.com/api/logs" {
			t.Errorf("request went to %q", request.path)
		}

		var records []map[string]any
		if err := json.Unmarshal([]byte(request.body), &records); err != nil {
			t.Fatalf("body is not a JSON array: %v\n%s", err, request.body)
		}
		if len(records) != wantSizes[i] {
			t.Errorf("request %d carried %d records, want %d", i, len(records), wantSizes[i])
		}

		if logType := request.header["Log-Type"]; len(logType) != 1 || logType[0] != "dnsmonster" {
			t.Errorf("Log-Type header = %v", logType)
		}
		if auth := request.header["Authorization"]; len(auth) != 1 || !strings.HasPrefix(auth[0], "SharedKey workspace:") {
			t.Errorf("Authorization header = %v", auth)
		}
	}

	if got := sent(); got != results {
		t.Errorf("sentinelSentToOutput grew by %d, want %d", got, results)
	}
}

// A refused batch is counted as failed.
func TestSentinelCountsFailedBatch(t *testing.T) {
	const results = 2

	captureSentinel(t, http.StatusForbidden)
	config := newSentinel(t, results)
	sent, failed := counterDelta("sentinelSentToOutput"), counterDelta("sentinelFailed")

	stop := startWorker(t, config.Output)
	send(t, config.outputChannel, results)
	stop()

	if sent() != 0 || failed() != results {
		t.Errorf("sent=%d failed=%d, want 0 and %d", sent(), failed(), results)
	}
}

const splunkCollector = "/services/collector"

// newSplunkHEC fakes a Splunk HTTP Event Collector with the given health.
func newSplunkHEC(t *testing.T, healthStatus int) *backend {
	return newBackend(t, func(w http.ResponseWriter, r received) {
		if strings.HasPrefix(r.path, splunkCollector+"/health") {
			w.WriteHeader(healthStatus)
		}
		_, _ = io.WriteString(w, `{"text":"Success","code":0}`)
	})
}

func newSplunk(t *testing.T) splunkConfig {
	return splunkConfig{
		SplunkOutputType:       outputAll,
		SplunkOutputToken:      "hec-token",
		SplunkOutputIndex:      "dns",
		SplunkOutputSource:     "dnsmonster",
		SplunkOutputSourceType: "json",
		outputMarshaller:       jsonMarshaller(t),
	}
}

// Events reach the collector endpoint with the token and the configured index,
// whether or not the endpoint was given with the collector path.
func TestSplunkSendsEvents(t *testing.T) {
	const results = 3

	for _, suffix := range []string{"", splunkCollector} {
		t.Run("endpoint"+suffix, func(t *testing.T) {
			server := newSplunkHEC(t, http.StatusOK)
			config := newSplunk(t)
			sent := counterDelta("splunkSentToOutput")

			conn := config.connectSplunk(server.URL + suffix)
			if conn.Unhealthy != 0 {
				t.Fatalf("healthy collector marked unhealthy: %v", conn.Err)
			}

			batch := []util.DNSResult{testResult(testQuery), testResult(testQuery), testResult(testQuery)}
			if err := config.splunkSendData(conn.Client, batch); err != nil {
				t.Fatalf("splunkSendData: %v", err)
			}

			posts := server.matching(http.MethodPost, splunkCollector)
			if len(posts) != 1 {
				t.Fatalf("got %d event posts, want 1", len(posts))
			}
			if got := strings.Count(posts[0].body, `"index":"dns"`); got != results {
				t.Errorf("post carried %d events for the index, want %d", got, results)
			}
			if auth := posts[0].header.Get("Authorization"); auth != "Splunk hec-token" {
				t.Errorf("Authorization = %q", auth)
			}
			if got := sent(); got != results {
				t.Errorf("splunkSentToOutput grew by %d, want %d", got, results)
			}
		})
	}
}

// A collector that fails its health check must not be picked for sending.
func TestSplunkSkipsUnhealthy(t *testing.T) {
	down := newSplunkHEC(t, http.StatusServiceUnavailable)
	up := newSplunkHEC(t, http.StatusOK)
	config := newSplunk(t)

	downConn := config.connectSplunk(down.URL)
	if downConn.Unhealthy == 0 {
		t.Fatal("collector failing its health check was marked healthy")
	}

	splunkConnMu.Lock()
	previous := splunkConnectionList
	splunkConnectionList = map[string]splunkConnection{down.URL: downConn}
	splunkConnMu.Unlock()
	t.Cleanup(func() {
		splunkConnMu.Lock()
		splunkConnectionList = previous
		splunkConnMu.Unlock()
	})

	if got := selectHealthyConnection(); got != "" {
		t.Errorf("picked %q with no healthy collector", got)
	}

	upConn := config.connectSplunk(up.URL)
	splunkConnMu.Lock()
	splunkConnectionList[up.URL] = upConn
	splunkConnMu.Unlock()

	if got := selectHealthyConnection(); got != up.URL {
		t.Errorf("picked %q, want the healthy collector %q", got, up.URL)
	}
}

// readLines returns every line of every file in dir.
func readLines(t *testing.T, dir string) []string {
	t.Helper()

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("reading %s: %v", dir, err)
	}

	var lines []string
	for _, entry := range entries {
		raw, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			t.Fatalf("reading %s: %v", entry.Name(), err)
		}
		lines = append(lines, strings.Split(strings.TrimSpace(string(raw)), "\n")...)
	}
	return lines
}

// The file output writes one line per result, after a header for CSV.
func TestFileOutputWritesRecords(t *testing.T) {
	const results = 3

	tests := []struct {
		format     string
		headerRows int
	}{
		{format: "json", headerRows: 0},
		{format: "csv", headerRows: 1},
	}

	for _, tt := range tests {
		t.Run(tt.format, func(t *testing.T) {
			setGeneralFlag(t, &util.GeneralFlags.ResultChannelSize, 0)
			dir := t.TempDir()
			config := &fileConfig{
				FileOutputType:        outputAll,
				FileOutputPath:        flags.Filename(dir),
				FileOutputRotateCron:  "0 0 * * *",
				FileOutputRotateCount: 4,
				FileOutputFormat:      tt.format,
			}

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if err := config.Initialize(ctx); err != nil {
				t.Fatalf("Initialize: %v", err)
			}

			send(t, config.OutputChannel(), results)
			cancel()
			config.Close()

			lines := readLines(t, dir)
			if len(lines) != tt.headerRows+results {
				t.Fatalf("file has %d lines, want %d:\n%s", len(lines), tt.headerRows+results, strings.Join(lines, "\n"))
			}
			for _, line := range lines[tt.headerRows:] {
				if !strings.Contains(line, testQuery) {
					t.Errorf("record does not carry the query: %s", line)
				}
			}
		})
	}
}

// Several stdout workers share one stream. Every result must come out as one
// whole line; interleaved writes would corrupt the JSON.
func TestStdoutWritesWholeLines(t *testing.T) {
	const workers, results = 4, 200

	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatalf("creating a pipe: %v", err)
	}
	setGeneralFlag(t, &os.Stdout, writer)

	// drain the pipe while the workers write, or they block on a full pipe
	lines := make(chan []string, 1)
	go func() {
		var got []string
		scanner := bufio.NewScanner(reader)
		for scanner.Scan() {
			got = append(got, scanner.Text())
		}
		if err := scanner.Err(); err != nil {
			t.Errorf("reading stdout back: %v", err)
		}
		lines <- got
	}()

	config := stdoutConfig{
		StdoutOutputType:        outputAll,
		StdoutOutputWorkerCount: workers,
		outputChannel:           make(chan util.DNSResult),
		closeChannel:            make(chan bool),
		outputMarshaller:        jsonMarshaller(t),
	}
	sent := counterDelta("stdoutSentToOutput")

	stop := startWorker(t, config.Output)
	send(t, config.outputChannel, results)
	stop()
	writer.Close()

	got := <-lines
	if len(got) != results {
		t.Fatalf("got %d lines, want %d", len(got), results)
	}
	for _, line := range got {
		var record map[string]any
		if err := json.Unmarshal([]byte(line), &record); err != nil {
			t.Fatalf("line is not one JSON record: %v\n%s", err, line)
		}
	}
	if got := sent(); got != results {
		t.Errorf("stdoutSentToOutput grew by %d, want %d", got, results)
	}
}

// A result arrives at the syslog server as one message carrying the record.
func TestSyslogSendsRecord(t *testing.T) {
	listener, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listening for syslog: %v", err)
	}
	defer listener.Close()

	config := syslogConfig{
		SyslogOutputType:     outputAll,
		SyslogOutputEndpoint: "udp://" + listener.LocalAddr().String(),
		outputChannel:        make(chan util.DNSResult),
		closeChannel:         make(chan bool),
		outputMarshaller:     jsonMarshaller(t),
	}

	stop := startWorker(t, config.Output)
	defer stop()
	send(t, config.outputChannel, 1)

	message := make([]byte, 4096)
	if err := listener.SetReadDeadline(time.Now().Add(testTimeout)); err != nil {
		t.Fatalf("setting the read deadline: %v", err)
	}
	n, _, err := listener.ReadFrom(message)
	if err != nil {
		t.Fatalf("no syslog message arrived: %v", err)
	}
	if !strings.Contains(string(message[:n]), testQuery) {
		t.Errorf("message does not carry the query: %s", message[:n])
	}
}

// An endpoint that is not a URL is reported instead of dialled.
func TestSyslogRejectsBadEndpoint(t *testing.T) {
	config := syslogConfig{SyslogOutputEndpoint: "://missing-scheme"}

	if _, err := config.connectSyslog(); err == nil {
		t.Error("connectSyslog accepted an endpoint that is not a URL")
	}
}

// Every row sent to the Parquet output can be read back from the file of that
// run, including the rows still buffered when the process stops.
func TestParquetWritesReadableFile(t *testing.T) {
	const batchSize, results = 2, 5

	setGeneralFlag(t, &util.GeneralFlags.ResultChannelSize, 0)
	dir := t.TempDir()
	config := &parquetConfig{
		ParquetOutputType:      outputAll,
		ParquetOutputPath:      flags.Filename(filepath.Join(dir, "dns.parquet")),
		ParquetFlushBatchSize:  batchSize,
		ParquetWorkerCount:     2,
		ParquetWriteBufferSize: 256000,
	}
	sent := counterDelta("parquetSentToOutput")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := config.Initialize(ctx); err != nil {
		t.Fatalf("Initialize: %v", err)
	}

	send(t, config.OutputChannel(), results)
	cancel()
	config.Close()

	files, err := filepath.Glob(filepath.Join(dir, "dns-*.parquet"))
	if err != nil || len(files) != 1 {
		t.Fatalf("want one per-run file, got %v (err %v)", files, err)
	}

	rows, err := parquet.ReadFile[parquetRow](files[0])
	if err != nil {
		t.Fatalf("reading the parquet file back: %v", err)
	}
	if len(rows) != results {
		t.Fatalf("file has %d rows, want %d", len(rows), results)
	}
	for _, row := range rows {
		if row.QueryName != testQuery || row.Protocol != "udp" || row.Qtype != uint32(mkdns.TypeA) {
			t.Errorf("row lost its fields: %+v", row)
		}
	}
	if got := sent(); got != results {
		t.Errorf("parquetSentToOutput grew by %d, want %d", got, results)
	}
}

// Points buffered in the Influx client are written when the worker stops.
func TestInfluxFlushesOnShutdown(t *testing.T) {
	const results = 2
	const writePath = "/api/v2/write"

	server := newBackend(t, func(w http.ResponseWriter, _ received) {
		w.WriteHeader(http.StatusNoContent)
	})
	config := influxConfig{
		InfluxOutputType:   outputAll,
		InfluxOutputServer: server.URL,
		InfluxOutputToken:  "token",
		InfluxOutputBucket: "bucket",
		InfluxOutputOrg:    "org",
		InfluxBatchSize:    1000,
		outputChannel:      make(chan util.DNSResult),
	}

	stop := startWorker(t, config.InfluxWorker)
	send(t, config.outputChannel, results)
	stop()

	writes := server.matching(http.MethodPost, writePath)
	if len(writes) != 1 {
		t.Fatalf("got %d writes, want 1", len(writes))
	}

	write := writes[0]
	if got := strings.Count(write.body, `question="`+testQuery+`"`); got != results {
		t.Errorf("write carried %d points for the query, want %d:\n%s", got, results, write.body)
	}
	if !strings.Contains(write.query, "bucket=bucket") || !strings.Contains(write.query, "org=org") {
		t.Errorf("write went to the wrong bucket or org: %s", write.query)
	}
	if auth := write.header.Get("Authorization"); auth != "Token token" {
		t.Errorf("Authorization = %q", auth)
	}
}

// elasticDocPath is where the client posts a document without an id.
const elasticDocPath = "/dns/_doc/"

// newElastic fakes the few Elasticsearch calls the output makes. indexExists
// decides the answer to the index check.
func newElastic(t *testing.T, indexExists bool) *backend {
	const index = "/dns"
	t.Helper()

	return newBackend(t, func(w http.ResponseWriter, r received) {
		w.Header().Set("Content-Type", "application/json")

		switch {
		case r.path == "/":
			_, _ = io.WriteString(w, `{"name":"fake","version":{"number":"6.8.0"}}`)
		case r.path == index && r.method == http.MethodHead && !indexExists:
			w.WriteHeader(http.StatusNotFound)
		case r.path == index && r.method == http.MethodPut:
			_, _ = io.WriteString(w, `{"acknowledged":true}`)
		case r.path == elasticDocPath:
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"_index":"dns","_type":"_doc","_id":"1","result":"created"}`)
		case r.path == index+"/_flush":
			_, _ = io.WriteString(w, `{"_shards":{"total":1,"successful":1,"failed":0}}`)
		}
	})
}

// The Elastic output creates its index when missing, leaves it alone when
// present, and indexes one document per result.
func TestElasticIndexesResults(t *testing.T) {
	const results = 2

	for _, indexExists := range []bool{false, true} {
		t.Run(fmt.Sprintf("indexExists=%v", indexExists), func(t *testing.T) {
			server := newElastic(t, indexExists)
			config := elasticConfig{
				ElasticOutputType:     outputAll,
				ElasticOutputEndpoint: server.URL,
				ElasticOutputIndex:    "dns",
				ElasticBatchSize:      1000,
				ElasticBatchDelay:     time.Hour,
				outputChannel:         make(chan util.DNSResult),
				closeChannel:          make(chan bool),
				outputMarshaller:      jsonMarshaller(t),
			}
			sent := counterDelta("elasticSentToOutput")

			stop := startWorker(t, config.Output)
			send(t, config.outputChannel, results)
			stop()

			created := len(server.matching(http.MethodPut, "/dns")) == 1
			if created == indexExists {
				t.Errorf("index created = %v while it existed = %v", created, indexExists)
			}

			docs := server.matching(http.MethodPost, elasticDocPath)
			if len(docs) != results {
				t.Fatalf("indexed %d documents, want %d", len(docs), results)
			}
			for _, doc := range docs {
				if !strings.Contains(doc.body, testQuery) {
					t.Errorf("document does not carry the query: %s", doc.body)
				}
			}
			if got := sent(); got != results {
				t.Errorf("elasticSentToOutput grew by %d, want %d", got, results)
			}
		})
	}
}

// The NATS payload must decode back to the result, with the whole DNS message
// in wire format for consumers that want more than the summary fields.
func TestNatsProtoRoundTrip(t *testing.T) {
	result := testResult(testQuery)
	result.Identity = "resolver-1"

	payload, err := dnsResultToProto(result)
	if err != nil {
		t.Fatalf("dnsResultToProto: %v", err)
	}

	var event pb.DNSEvent
	if err := proto.Unmarshal(payload, &event); err != nil {
		t.Fatalf("payload is not a DNSEvent: %v", err)
	}

	if event.GetQname() != testQuery || event.GetQtype() != uint32(mkdns.TypeA) {
		t.Errorf("question = %q/%d", event.GetQname(), event.GetQtype())
	}
	if event.GetTimestampNs() != result.Timestamp.UnixNano() {
		t.Errorf("timestamp = %d, want %d", event.GetTimestampNs(), result.Timestamp.UnixNano())
	}
	if !net.IP(event.GetSrcIp()).Equal(result.SrcIP) || !net.IP(event.GetDstIp()).Equal(result.DstIP) {
		t.Errorf("addresses = %v -> %v", net.IP(event.GetSrcIp()), net.IP(event.GetDstIp()))
	}
	if event.GetSrcPort() != 5353 || event.GetDstPort() != 53 || event.GetProtocol() != "udp" {
		t.Errorf("transport = %d -> %d over %q", event.GetSrcPort(), event.GetDstPort(), event.GetProtocol())
	}
	if event.GetIdentity() != "resolver-1" || event.GetIsResponse() {
		t.Errorf("identity = %q, response = %v", event.GetIdentity(), event.GetIsResponse())
	}

	var wire mkdns.Msg
	if err := wire.Unpack(event.GetDnsWire()); err != nil {
		t.Fatalf("wire message does not unpack: %v", err)
	}
	if len(wire.Question) != 1 || wire.Question[0].Name != testQuery {
		t.Errorf("wire message question = %+v", wire.Question)
	}
}

// The Kafka writer is built from flags alone, so a wrong mapping only shows
// up against a live broker. Check the mapping here.
func TestKafkaWriterFromConfig(t *testing.T) {
	base := kafkaConfig{
		KafkaOutputBroker: []string{"127.0.0.1:9092"},
		KafkaOutputTopic:  "dns",
		KafkaBatchSize:    500,
		KafkaBatchDelay:   2 * time.Second,
	}

	t.Run("plain", func(t *testing.T) {
		writer := base.getWriter()
		transport := writer.Transport.(*kafka.Transport)

		if writer.Topic != "dns" || writer.BatchSize != 500 || writer.BatchTimeout != 2*time.Second {
			t.Errorf("topic=%q batch=%d timeout=%v", writer.Topic, writer.BatchSize, writer.BatchTimeout)
		}
		if writer.Addr.String() != "127.0.0.1:9092" {
			t.Errorf("broker = %q", writer.Addr.String())
		}
		if transport.TLS != nil || transport.SASL != nil {
			t.Error("TLS or SASL enabled without being asked for")
		}
		if writer.Compression != 0 {
			t.Errorf("compression = %v without --kafkacompress", writer.Compression)
		}
	})

	t.Run("sasl", func(t *testing.T) {
		config := base
		config.KafkaSASLCredentials = "user:pass"

		mechanism, ok := config.getWriter().Transport.(*kafka.Transport).SASL.(plain.Mechanism)
		if !ok || mechanism.Username != "user" || mechanism.Password != "pass" {
			t.Errorf("SASL mechanism = %+v", mechanism)
		}
	})

	t.Run("malformed sasl", func(t *testing.T) {
		config := base
		config.KafkaSASLCredentials = "no-separator"

		if sasl := config.getWriter().Transport.(*kafka.Transport).SASL; sasl != nil {
			t.Errorf("malformed credentials produced a SASL mechanism: %+v", sasl)
		}
	})

	t.Run("tls", func(t *testing.T) {
		config := base
		config.KafkaSecure = true

		if config.getWriter().Transport.(*kafka.Transport).TLS == nil {
			t.Error("--kafkasecure did not enable TLS")
		}
	})

	codecs := map[string]kafka.Compression{"gzip": kafka.Gzip, "snappy": kafka.Snappy, "lz4": kafka.Lz4, "zstd": kafka.Zstd}
	for name, want := range codecs {
		t.Run(name, func(t *testing.T) {
			config := base
			config.KafkaCompress = true
			config.KafkaCompressionType = name

			if got := config.getWriter().Compression; got != want {
				t.Errorf("compression = %v, want %v", got, want)
			}
		})
	}
}

// fakeBatch stands in for a ClickHouse batch. Only the calls the writer makes
// are implemented; any other would panic on the nil embedded interface.
type fakeBatch struct {
	driver.Batch

	rows    [][]any
	sendErr error
	sends   int
}

func (b *fakeBatch) Append(row ...any) error {
	b.rows = append(b.rows, row)
	return nil
}

func (b *fakeBatch) Rows() int { return len(b.rows) }

func (b *fakeBatch) Send() error {
	b.sends++
	return b.sendErr
}

func newClickhouseWriter(t *testing.T, batch *fakeBatch, queued int) *clickhouseWriter {
	config := clickhouseConfig{
		ClickhouseOutputType: outputAll,
		outputChannel:        make(chan util.DNSResult, queued),
		outputMarshaller:     jsonMarshaller(t),
	}

	return &clickhouseWriter{
		config:       config,
		batch:        batch,
		sentToOutput: metrics.NewCounter(),
		skipped:      metrics.NewCounter(),
		failed:       metrics.NewCounter(),
	}
}

// On shutdown the writer must empty its queue into the batch before the last
// send, with one value per table column in every row.
func TestClickhouseDrainsQueue(t *testing.T) {
	const queued = 3

	batch := &fakeBatch{}
	writer := newClickhouseWriter(t, batch, queued)
	for i := 0; i < queued; i++ {
		writer.config.outputChannel <- testResult(testQuery)
	}

	writer.drain()
	writer.flush()

	if batch.Rows() != queued || batch.sends != 1 {
		t.Fatalf("batch has %d rows after %d sends, want %d rows and 1 send", batch.Rows(), batch.sends, queued)
	}
	for _, row := range batch.rows {
		if len(row) != len(clickhouseColumns) {
			t.Errorf("row has %d values for %d columns", len(row), len(clickhouseColumns))
		}
	}
	if writer.sentToOutput.Count() != queued || writer.failed.Count() != 0 {
		t.Errorf("sent=%d failed=%d, want %d and 0", writer.sentToOutput.Count(), writer.failed.Count(), queued)
	}
}

// Rows of a batch that ClickHouse refuses are counted as failed.
func TestClickhouseCountsFailedSend(t *testing.T) {
	const rows = 2

	batch := &fakeBatch{sendErr: errors.New("connection reset")}
	writer := newClickhouseWriter(t, batch, 0)
	for i := 0; i < rows; i++ {
		writer.add(testResult(testQuery))
	}

	writer.flush()

	if got := writer.failed.Count(); got != rows {
		t.Errorf("failed = %d, want %d", got, rows)
	}
}

// Without flags every registered output is off: Initialize must refuse, so the
// dispatcher drops it instead of feeding a worker that was never started.
func TestOutputsDisabledByDefault(t *testing.T) {
	if len(util.GlobalDispatchList) == 0 {
		t.Fatal("no output registered itself")
	}

	for _, output := range util.GlobalDispatchList {
		if err := output.Initialize(context.Background()); err == nil {
			t.Errorf("%T initialized with its output type unset", output)
		}
	}
}
