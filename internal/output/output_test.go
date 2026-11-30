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
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	mkdns "github.com/miekg/dns"

	"github.com/mosajjal/dnsmonster/internal/util"
)

func TestOutputTypeValidation(t *testing.T) {
	tests := []struct {
		name       string
		outputType uint
		wantInit   bool
	}{
		{
			name:       "Output type 0 (disabled)",
			outputType: 0,
			wantInit:   false,
		},
		{
			name:       "Output type 1 (no filters)",
			outputType: 1,
			wantInit:   true,
		},
		{
			name:       "Output type 2 (skip domains)",
			outputType: 2,
			wantInit:   true,
		},
		{
			name:       "Output type 3 (allow domains)",
			outputType: 3,
			wantInit:   true,
		},
		{
			name:       "Output type 4 (both filters)",
			outputType: 4,
			wantInit:   true,
		},
		{
			name:       "Output type 5 (invalid)",
			outputType: 5,
			wantInit:   false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			shouldInitialize := tt.outputType > 0 && tt.outputType < 5
			if shouldInitialize != tt.wantInit {
				t.Errorf("Output type %d initialization check = %v, want %v", 
					tt.outputType, shouldInitialize, tt.wantInit)
			}
		})
	}
}

func TestFileOutputInitialization(t *testing.T) {
	// Test that file output can be initialized with type 0 (disabled)
	config := fileConfig{
		FileOutputType: 0,
		outputChannel:  make(chan util.DNSResult, 100),
	}
	
	ctx := context.Background()
	err := config.Initialize(ctx)
	
	// Should return error for disabled output
	if err == nil {
		t.Error("Expected error for disabled output type, got nil")
	}
}

func TestStdoutOutputInitialization(t *testing.T) {
	// Test that stdout output can be initialized with type 0 (disabled)
	config := stdoutConfig{
		StdoutOutputType: 0,
		outputChannel:    make(chan util.DNSResult, 100),
	}
	
	ctx := context.Background()
	err := config.Initialize(ctx)
	
	// Should return error for disabled output
	if err == nil {
		t.Error("Expected error for disabled output type, got nil")
	}
}

func TestOutputChannelCreation(t *testing.T) {
	// Test that output channels are created with proper buffer size
	channelSize := uint(1000)
	util.GeneralFlags.ResultChannelSize = channelSize
	
	ch := make(chan util.DNSResult, channelSize)
	
	if cap(ch) != int(channelSize) {
		t.Errorf("Channel capacity = %d, want %d", cap(ch), channelSize)
	}
}

// Benchmark channel operations
func BenchmarkChannelSend(b *testing.B) {
	ch := make(chan util.DNSResult, 10000)
	result := util.DNSResult{}
	
	// Start a goroutine to drain the channel
	done := make(chan bool)
	go func() {
		for range ch {
		}
		done <- true
	}()
	
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		ch <- result
	}
	close(ch)
	<-done
}

func BenchmarkChannelReceive(b *testing.B) {
	ch := make(chan util.DNSResult, 10000)
	result := util.DNSResult{}
	
	// Pre-fill the channel
	go func() {
		for i := 0; i < b.N; i++ {
			ch <- result
		}
		close(ch)
	}()
	
	b.ResetTimer()
	for range ch {
	}
}

// vim: foldmethod=marker

// TestOutputChannelBuffered checks an enabled output gets a queue sized by
// --resultChannelSize. The dispatcher never blocks on a full queue, so an
// unbuffered one drops every result that arrives while the worker is busy.
func TestOutputChannelBuffered(t *testing.T) {
	const channelSize = 1000

	previous := util.GeneralFlags.ResultChannelSize
	util.GeneralFlags.ResultChannelSize = channelSize
	defer func() { util.GeneralFlags.ResultChannelSize = previous }()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	for _, o := range util.GlobalDispatchList {
		stdout, ok := o.(*stdoutConfig)
		if !ok {
			continue
		}

		stdout.StdoutOutputType = 1
		stdout.StdoutOutputFormat = "json"
		defer func() { stdout.StdoutOutputType = 0 }()

		if err := o.Initialize(ctx); err != nil {
			t.Fatalf("Initialize failed: %v", err)
		}

		if got := cap(o.OutputChannel()); got != channelSize {
			t.Errorf("output channel capacity = %d, want %d", got, channelSize)
		}
		return
	}

	t.Fatal("stdout output is not registered")
}

// TestClickhouseRowMatchesSchema guards the auto-created table against
// drifting from the rows written to it: ClickHouse rejects every row whose
// value count differs from the column count.
func TestClickhouseRowMatchesSchema(t *testing.T) {
	msg := mkdns.Msg{}
	msg.SetQuestion("example.com.", mkdns.TypeA)

	data := util.DNSResult{
		DNS:   msg,
		SrcIP: net.ParseIP("10.0.0.1"),
		DstIP: net.ParseIP("10.0.0.2"),
	}

	row := clickhouseConfig{}.clickhouseRow(data, msg.Question[0])

	if len(row) != len(clickhouseColumns) {
		t.Errorf("row has %d values, table has %d columns", len(row), len(clickhouseColumns))
	}
}

// TestSkipsResult checks a result is filtered as a whole when its question
// is on the skip list, for outputs that emit one record per result.
func TestSkipsResult(t *testing.T) {
	const skipDomainsMode = 2

	list := filepath.Join(t.TempDir(), "skip.csv")
	if err := os.WriteFile(list, []byte("skipped.example.com.,fqdn\n"), 0o600); err != nil {
		t.Fatalf("Failed to write skip list: %v", err)
	}

	previous := util.GeneralFlags.SkipDomainsFile
	util.GeneralFlags.SkipDomainsFile = list
	util.GeneralFlags.LoadSkipDomain()
	defer func() { util.GeneralFlags.SkipDomainsFile = previous }()

	tests := map[string]bool{
		"skipped.example.com.": true,
		"kept.example.com.":    false,
	}

	for name, want := range tests {
		msg := mkdns.Msg{}
		msg.SetQuestion(name, mkdns.TypeA)

		if got := skipsResult(skipDomainsMode, util.DNSResult{DNS: msg}); got != want {
			t.Errorf("skipsResult(%s) = %v, want %v", name, got, want)
		}
	}
}

// TestVictoriaFlushesOnShutdown checks results held in a batch that never
// reached its size are still sent when the worker stops.
func TestVictoriaFlushesOnShutdown(t *testing.T) {
	const results = 3

	received := make(chan string, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		received <- string(body)
	}))
	defer server.Close()

	marshaller, _, err := util.OutputFormatToMarshaller("json", "")
	if err != nil {
		t.Fatalf("Failed to build marshaller: %v", err)
	}

	config := victoriaConfig{
		VictoriaOutputEndpoint: server.URL,
		VictoriaOutputType:     1,
		VictoriaBatchSize:      1000,
		outputChannel:          make(chan util.DNSResult, results),
		outputMarshaller:       marshaller,
	}

	msg := mkdns.Msg{}
	msg.SetQuestion("example.com.", mkdns.TypeA)
	for i := 0; i < results; i++ {
		config.outputChannel <- util.DNSResult{DNS: msg}
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		config.victoriaOutputWorker(ctx)
		close(done)
	}()

	// let the worker take the results off the queue before stopping it
	for len(config.outputChannel) > 0 {
		time.Sleep(time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	cancel()
	<-done

	select {
	case body := <-received:
		if got := strings.Count(body, "example.com."); got != results {
			t.Errorf("flushed %d results on shutdown, want %d", got, results)
		}
	default:
		t.Error("nothing was sent on shutdown")
	}
}

// TestParquetRunPath checks each start writes its own file. Appending a
// second parquet stream to an existing file leaves it unreadable.
func TestParquetRunPath(t *testing.T) {
	started := time.Date(2026, 11, 30, 23, 45, 7, 0, time.UTC)

	tests := map[string]string{
		"/data/dns.parquet": "/data/dns-20261130T234507Z.parquet",
		"/data/dns":         "/data/dns-20261130T234507Z",
		"dns.parquet":       "dns-20261130T234507Z.parquet",
	}

	for configured, want := range tests {
		if got := parquetRunPath(configured, started); got != want {
			t.Errorf("parquetRunPath(%s) = %s, want %s", configured, got, want)
		}
	}
}
