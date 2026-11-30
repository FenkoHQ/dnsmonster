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

package capture

import (
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestSampleRatioParsing(t *testing.T) {
	tests := []struct {
		name      string
		ratio     string
		wantA     int
		wantB     int
		wantError bool
	}{
		{
			name:      "1:1 ratio (no sampling)",
			ratio:     "1:1",
			wantA:     1,
			wantB:     1,
			wantError: false,
		},
		{
			name:      "1:100 ratio (1% sampling)",
			ratio:     "1:100",
			wantA:     1,
			wantB:     100,
			wantError: false,
		},
		{
			name:      "1:10 ratio (10% sampling)",
			ratio:     "1:10",
			wantA:     1,
			wantB:     10,
			wantError: false,
		},
		{
			name:      "Invalid ratio - missing colon",
			ratio:     "1-100",
			wantA:     0,
			wantB:     0,
			wantError: true,
		},
		{
			name:      "Invalid ratio - A > B",
			ratio:     "100:1",
			wantA:     0,
			wantB:     0,
			wantError: true,
		},
		{
			name:      "Invalid ratio - non-numeric",
			ratio:     "a:b",
			wantA:     0,
			wantB:     0,
			wantError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ratioNumbers := strings.Split(tt.ratio, ":")
			if len(ratioNumbers) != 2 {
				if !tt.wantError {
					t.Errorf("Expected valid ratio parsing, got invalid format")
				}
				return
			}

			ratioA, errA := strconv.Atoi(ratioNumbers[0])
			ratioB, errB := strconv.Atoi(ratioNumbers[1])

			hasError := errA != nil || errB != nil || ratioA > ratioB
			if hasError != tt.wantError {
				t.Errorf("Error status = %v, want %v", hasError, tt.wantError)
				return
			}

			if !tt.wantError {
				if ratioA != tt.wantA || ratioB != tt.wantB {
					t.Errorf("Got ratio %d:%d, want %d:%d", ratioA, ratioB, tt.wantA, tt.wantB)
				}
			}
		})
	}
}

func TestDedupHashTable(t *testing.T) {
	dedupTable := make(map[uint64]bool)

	// Simulate adding packets
	testHashes := []uint64{1, 2, 3, 1, 2, 4, 5}
	duplicates := 0

	for _, hash := range testHashes {
		if _, exists := dedupTable[hash]; exists {
			duplicates++
		} else {
			dedupTable[hash] = true
		}
	}

	expectedDuplicates := 2 // hash 1 and 2 appear twice
	if duplicates != expectedDuplicates {
		t.Errorf("Found %d duplicates, want %d", duplicates, expectedDuplicates)
	}

	expectedUnique := 5 // hashes 1, 2, 3, 4, 5
	if len(dedupTable) != expectedUnique {
		t.Errorf("Dedup table has %d entries, want %d", len(dedupTable), expectedUnique)
	}
}

func TestPortValidation(t *testing.T) {
	tests := []struct {
		name    string
		port    uint
		wantErr bool
	}{
		{
			name:    "Valid port 53",
			port:    53,
			wantErr: false,
		},
		{
			name:    "Valid port 8053",
			port:    8053,
			wantErr: false,
		},
		{
			name:    "Valid port 1",
			port:    1,
			wantErr: false,
		},
		{
			name:    "Valid port 65535",
			port:    65535,
			wantErr: false,
		},
		{
			name:    "Invalid port 0",
			port:    0,
			wantErr: true,
		},
		{
			name:    "Invalid port > 65535",
			port:    65536,
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.port > 65535 || tt.port < 1
			if err != tt.wantErr {
				t.Errorf("Port validation = %v, want %v", err, tt.wantErr)
			}
		})
	}
}

// TestDedupHashTableConcurrency verifies that concurrent reads and writes
// to the dedup hash table are safe when protected by the mutex.
// Must pass with -race.
func TestDedupHashTableConcurrency(t *testing.T) {
	config := &captureConfig{
		dedupHashTable: make(map[uint64]bool),
	}

	const goroutines = 10
	const iterations = 1000

	var wg sync.WaitGroup

	// Launch writer goroutines
	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < iterations; j++ {
				hash := FNV1A([]byte{byte(id), byte(j), byte(j >> 8)})
				config.dedupMu.RLock()
				_, exists := config.dedupHashTable[hash]
				config.dedupMu.RUnlock()
				if !exists {
					config.dedupMu.Lock()
					config.dedupHashTable[hash] = true
					config.dedupMu.Unlock()
				}
			}
		}(i)
	}

	// Launch a goroutine that clears the table (simulating the ticker)
	wg.Add(1)
	go func() {
		defer wg.Done()
		for j := 0; j < 10; j++ {
			config.dedupMu.Lock()
			config.dedupHashTable = make(map[uint64]bool)
			config.dedupMu.Unlock()
			time.Sleep(time.Millisecond)
		}
	}()

	wg.Wait()

	// If we got here without a race detector complaint, the test passes
	config.dedupMu.RLock()
	size := len(config.dedupHashTable)
	config.dedupMu.RUnlock()
	t.Logf("Final dedup table size: %d", size)
}

// TestDedupHashTableClearing verifies the clearing mechanism works:
// entries are removed when the table is cleared.
func TestDedupHashTableClearing(t *testing.T) {
	config := &captureConfig{
		dedupHashTable: make(map[uint64]bool),
	}

	// Add some entries
	for i := uint64(0); i < 100; i++ {
		config.dedupMu.Lock()
		config.dedupHashTable[i] = true
		config.dedupMu.Unlock()
	}

	config.dedupMu.RLock()
	if len(config.dedupHashTable) != 100 {
		config.dedupMu.RUnlock()
		t.Fatalf("Expected 100 entries, got %d", len(config.dedupHashTable))
	}
	config.dedupMu.RUnlock()

	// Clear the table (simulating what the ticker does)
	config.dedupMu.Lock()
	config.dedupHashTable = make(map[uint64]bool)
	config.dedupMu.Unlock()

	config.dedupMu.RLock()
	if len(config.dedupHashTable) != 0 {
		config.dedupMu.RUnlock()
		t.Fatalf("Expected 0 entries after clearing, got %d", len(config.dedupHashTable))
	}
	config.dedupMu.RUnlock()

	// Verify we can add entries again after clearing
	config.dedupMu.Lock()
	config.dedupHashTable[42] = true
	config.dedupMu.Unlock()

	config.dedupMu.RLock()
	if len(config.dedupHashTable) != 1 {
		config.dedupMu.RUnlock()
		t.Fatalf("Expected 1 entry after re-adding, got %d", len(config.dedupHashTable))
	}
	_, exists := config.dedupHashTable[42]
	config.dedupMu.RUnlock()
	if !exists {
		t.Fatal("Expected key 42 to exist")
	}
}

// Benchmark dedup hash lookup
func BenchmarkDedupLookup(b *testing.B) {
	dedupTable := make(map[uint64]bool)
	// Pre-populate with 10000 entries
	for i := uint64(0); i < 10000; i++ {
		dedupTable[i] = true
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = dedupTable[uint64(i%10000)]
	}
}

// vim: foldmethod=marker

// TestRatioSamplerKeepsExactShare checks --sampleRatio a:b keeps exactly a of
// every b packets, e.g. 1:100 over 1000 packets keeps 10.
func TestRatioSamplerKeepsExactShare(t *testing.T) {
	tests := []struct {
		keep     int
		outOf    int
		packets  int
		wantKept int
	}{
		{keep: 1, outOf: 1, packets: 100, wantKept: 100},
		{keep: 1, outOf: 10, packets: 100, wantKept: 10},
		{keep: 1, outOf: 100, packets: 1000, wantKept: 10},
		{keep: 3, outOf: 10, packets: 1000, wantKept: 300},
		{keep: 0, outOf: 10, packets: 100, wantKept: 0},
	}

	for _, tt := range tests {
		sampling := ratioSampler{keep: tt.keep, outOf: tt.outOf}

		kept := 0
		for i := 0; i < tt.packets; i++ {
			if !sampling.skip() {
				kept++
			}
		}

		if kept != tt.wantKept {
			t.Errorf("ratio %d:%d kept %d of %d packets, want %d", tt.keep, tt.outOf, kept, tt.packets, tt.wantKept)
		}
	}
}
