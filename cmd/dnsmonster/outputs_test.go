package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	metrics "github.com/rcrowley/go-metrics"

	"github.com/mosajjal/dnsmonster/internal/util"
)

const (
	// waitTimeout bounds every wait on the dispatcher. It only elapses when
	// a test is about to fail.
	waitTimeout = 5 * time.Second

	// settleTime is how long a test watches for something that must not happen.
	settleTime = 50 * time.Millisecond

	// idleRefresh keeps the domain-file tickers quiet for a whole test.
	idleRefresh = time.Hour

	// fastRefresh makes the domain-file tickers fire almost at once.
	fastRefresh = 5 * time.Millisecond

	pollInterval = 2 * time.Millisecond

	resultCount = 5

	dispatchedCounter = "dispatchedPackets"
	droppedCounter    = "droppedPackets"

	// output types understood by util.CheckIfWeSkip
	filterSkip  = 2
	filterAllow = 3

	listedDomain = "listed.example.com."
)

var errDisabled = errors.New("output disabled")

// fakeOutput is an output whose Initialize result, channel size and Close
// behaviour are chosen by the test.
type fakeOutput struct {
	initErr error
	ch      chan util.DNSResult
	closed  chan struct{} // closed once Close returns
	hold    chan struct{} // when set, Close blocks until it is closed
}

func newFakeOutput(capacity int) *fakeOutput {
	return &fakeOutput{
		ch:     make(chan util.DNSResult, capacity),
		closed: make(chan struct{}),
	}
}

func (f *fakeOutput) Initialize(context.Context) error { return f.initErr }

func (f *fakeOutput) Output(context.Context) {}

func (f *fakeOutput) OutputChannel() chan util.DNSResult { return f.ch }

func (f *fakeOutput) Close() {
	if f.hold != nil {
		<-f.hold
	}
	close(f.closed)
}

// isClosed reports whether Close has returned.
func (f *fakeOutput) isClosed() bool {
	select {
	case <-f.closed:
		return true
	default:
		return false
	}
}

// useOutputs swaps the dispatch list for the given fakes and quiets the
// domain-file tickers. The real list and flags come back when the test ends.
func useOutputs(t *testing.T, outputs ...*fakeOutput) {
	t.Helper()

	savedList, savedFlags := util.GlobalDispatchList, util.GeneralFlags
	t.Cleanup(func() {
		util.GlobalDispatchList, util.GeneralFlags = savedList, savedFlags
	})

	// a fresh slice: setupOutputs compacts the list in place
	list := make([]util.GenericOutput, 0, len(outputs))
	for _, o := range outputs {
		list = append(list, o)
	}
	util.GlobalDispatchList = list

	util.GeneralFlags.SkipDomainsFile = ""
	util.GeneralFlags.AllowDomainsFile = ""
	util.GeneralFlags.SkipDomainsRefreshInterval = idleRefresh
	util.GeneralFlags.AllowDomainsRefreshInterval = idleRefresh
}

// keepCounter puts a go-metrics counter back to its pre-test state.
func keepCounter(t *testing.T, name string) {
	t.Helper()

	existing, ok := metrics.DefaultRegistry.Get(name).(metrics.Counter)
	if !ok {
		t.Cleanup(func() { metrics.DefaultRegistry.Unregister(name) })
		return
	}

	before := existing.Count()
	t.Cleanup(func() {
		existing.Clear()
		existing.Inc(before)
	})
}

// counterValue reads a counter, treating an unregistered one as zero.
func counterValue(name string) int64 {
	counter, ok := metrics.DefaultRegistry.Get(name).(metrics.Counter)
	if !ok {
		return 0
	}

	return counter.Count()
}

// startDispatch runs setupOutputs in the background. The returned stop
// cancels it and hands back its error once it has closed the outputs.
func startDispatch(t *testing.T, results chan util.DNSResult) (stop func() error) {
	t.Helper()

	keepCounter(t, dispatchedCounter)
	keepCounter(t, droppedCounter)

	ctx, cancel := context.WithCancel(context.Background())
	finished := make(chan error, 1)
	go func() { finished <- setupOutputs(ctx, &results) }()

	var err error
	stopped := false

	stop = func() error {
		if stopped {
			return err
		}
		stopped = true

		cancel()
		select {
		case err = <-finished:
		case <-time.After(waitTimeout):
			t.Fatal("setupOutputs did not return after its context was cancelled")
		}

		return err
	}

	// runs before the cleanups that restore the globals it reads
	t.Cleanup(func() { _ = stop() })

	return stop
}

// send pushes n results into the dispatcher, tagged 0..n-1 in DNS.Id.
func send(t *testing.T, results chan util.DNSResult, n int) {
	t.Helper()

	for i := range n {
		result := util.DNSResult{}
		result.DNS.Id = util.SafeIntToUint16(i)

		select {
		case results <- result:
		case <-time.After(waitTimeout):
			t.Fatalf("dispatcher did not take result %d", i)
		}
	}
}

// receiveIDs reads n results from an output and returns their tags.
func receiveIDs(t *testing.T, o *fakeOutput, n int) []uint16 {
	t.Helper()

	ids := make([]uint16, 0, n)
	for range n {
		select {
		case result := <-o.ch:
			ids = append(ids, result.DNS.Id)
		case <-time.After(waitTimeout):
			t.Fatalf("output got %d of %d results", len(ids), n)
		}
	}

	return ids
}

// checkSequence fails unless ids is exactly 0..n-1 in order.
func checkSequence(t *testing.T, ids []uint16, n int) {
	t.Helper()

	if len(ids) != n {
		t.Fatalf("got %d results, want %d", len(ids), n)
	}
	for i, id := range ids {
		if int(id) != i {
			t.Errorf("result %d carries id %d", i, id)
		}
	}
}

// With every output disabled there is nothing to dispatch to, so startup
// must fail instead of silently discarding all traffic.
func TestSetupNoOutputs(t *testing.T) {
	tests := []struct {
		name    string
		outputs []*fakeOutput
	}{
		{"empty list", nil},
		{"all disabled", []*fakeOutput{{initErr: errDisabled}, {initErr: errDisabled}}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			useOutputs(t, tt.outputs...)
			results := make(chan util.DNSResult)

			finished := make(chan error, 1)
			go func() { finished <- setupOutputs(context.Background(), &results) }()

			select {
			case err := <-finished:
				if err == nil {
					t.Error("setupOutputs() returned no error without outputs")
				}
			case <-time.After(waitTimeout):
				t.Fatal("setupOutputs() kept running without outputs")
			}

			if len(util.GlobalDispatchList) != 0 {
				t.Errorf("dispatch list holds %d outputs, want none", len(util.GlobalDispatchList))
			}
		})
	}
}

// Outputs whose Initialize fails are dropped from the dispatch list, get
// no results and are not closed. The enabled ones get every result, in order.
func TestSetupDropsDisabled(t *testing.T) {
	first, second := newFakeOutput(resultCount), newFakeOutput(resultCount)
	disabled := newFakeOutput(resultCount)
	disabled.initErr = errDisabled

	useOutputs(t, first, disabled, second)
	results := make(chan util.DNSResult)
	stop := startDispatch(t, results)

	send(t, results, resultCount)

	checkSequence(t, receiveIDs(t, first, resultCount), resultCount)
	checkSequence(t, receiveIDs(t, second, resultCount), resultCount)

	if err := stop(); err != nil {
		t.Errorf("setupOutputs() = %v, want nil after cancellation", err)
	}

	if len(disabled.ch) != 0 {
		t.Errorf("disabled output received %d results", len(disabled.ch))
	}

	want := []util.GenericOutput{first, second}
	if len(util.GlobalDispatchList) != len(want) {
		t.Fatalf("dispatch list holds %d outputs, want %d", len(util.GlobalDispatchList), len(want))
	}
	for i := range want {
		if util.GlobalDispatchList[i] != want[i] {
			t.Errorf("dispatch list entry %d is not the enabled output %d", i, i)
		}
	}

	if !first.isClosed() || !second.isClosed() {
		t.Error("an enabled output was not closed on shutdown")
	}
	if disabled.isClosed() {
		t.Error("the disabled output was closed")
	}
}

// A stalled output must not hold back the others: its overflow is dropped
// and counted, while a healthy output still gets everything.
func TestSetupFullChannel(t *testing.T) {
	const stalledCapacity = 1

	stalled, healthy := newFakeOutput(stalledCapacity), newFakeOutput(resultCount)

	useOutputs(t, stalled, healthy)
	results := make(chan util.DNSResult)
	stop := startDispatch(t, results)

	dispatchedBefore, droppedBefore := counterValue(dispatchedCounter), counterValue(droppedCounter)

	// nobody reads the stalled output while these are sent
	send(t, results, resultCount)

	checkSequence(t, receiveIDs(t, healthy, resultCount), resultCount)

	// stopping first makes the counters final before they are read
	if err := stop(); err != nil {
		t.Fatalf("setupOutputs() = %v, want nil after cancellation", err)
	}

	checkSequence(t, receiveIDs(t, stalled, stalledCapacity), stalledCapacity)
	if len(stalled.ch) != 0 {
		t.Errorf("stalled output holds %d results beyond its capacity", len(stalled.ch))
	}

	wantDropped := int64(resultCount - stalledCapacity)
	if got := counterValue(droppedCounter) - droppedBefore; got != wantDropped {
		t.Errorf("dropped counter grew by %d, want %d", got, wantDropped)
	}

	wantDispatched := int64(resultCount + stalledCapacity)
	if got := counterValue(dispatchedCounter) - dispatchedBefore; got != wantDispatched {
		t.Errorf("dispatched counter grew by %d, want %d", got, wantDispatched)
	}
}

// The dispatcher re-reads the domain files on a timer, so a list that
// appears after startup must take effect without a restart.
func TestSetupReloadsDomains(t *testing.T) {
	tests := []struct {
		name       string
		filterType uint
		configure  func(path string)
		wantSkip   bool
	}{
		{
			name:       "skip list",
			filterType: filterSkip,
			configure: func(path string) {
				util.GeneralFlags.SkipDomainsFile = path
				util.GeneralFlags.SkipDomainsRefreshInterval = fastRefresh
			},
			wantSkip: true,
		},
		{
			name:       "allow list",
			filterType: filterAllow,
			configure: func(path string) {
				util.GeneralFlags.AllowDomainsFile = path
				util.GeneralFlags.AllowDomainsRefreshInterval = fastRefresh
			},
			wantSkip: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "domains.csv")
			if err := os.WriteFile(path, []byte(listedDomain+",fqdn\n"), 0o600); err != nil {
				t.Fatalf("writing domain list: %v", err)
			}

			useOutputs(t, newFakeOutput(resultCount))
			tt.configure(path)

			// nothing is loaded yet, so the name is on neither list
			if util.CheckIfWeSkip(tt.filterType, listedDomain) == tt.wantSkip {
				t.Fatal("domain list is in effect before the dispatcher started")
			}

			startDispatch(t, make(chan util.DNSResult))

			deadline := time.After(waitTimeout)
			for util.CheckIfWeSkip(tt.filterType, listedDomain) != tt.wantSkip {
				select {
				case <-deadline:
					t.Fatal("dispatcher never loaded the domain list")
				case <-time.After(pollInterval):
				}
			}
		})
	}
}

// closeOutputs must not return while an output is still flushing, or the
// process exits with a batch in flight.
func TestCloseOutputsWaits(t *testing.T) {
	quick, slow := newFakeOutput(0), newFakeOutput(0)
	slow.hold = make(chan struct{})

	useOutputs(t, quick, slow)

	returned := make(chan struct{})
	go func() {
		closeOutputs()
		close(returned)
	}()

	select {
	case <-returned:
		t.Fatal("closeOutputs() returned while an output was still closing")
	case <-time.After(settleTime):
	}

	close(slow.hold)

	select {
	case <-returned:
	case <-time.After(waitTimeout):
		t.Fatal("closeOutputs() did not return after every output closed")
	}

	if !quick.isClosed() || !slow.isClosed() {
		t.Error("closeOutputs() returned before every output closed")
	}
}

// An output that never closes must not hang shutdown: closeOutputs gives
// up after outputFlushTimeout, having still closed the healthy outputs.
func TestCloseOutputsTimeout(t *testing.T) {
	if testing.Short() {
		t.Skip("waits for the full output flush timeout")
	}

	// how late closeOutputs may return before the test calls it hung
	const lateness = 2 * time.Second

	quick, stuck := newFakeOutput(0), newFakeOutput(0)
	stuck.hold = make(chan struct{})
	t.Cleanup(func() { close(stuck.hold) })

	useOutputs(t, quick, stuck)

	returned := make(chan struct{})
	start := time.Now()
	go func() {
		closeOutputs()
		close(returned)
	}()

	select {
	case <-returned:
	case <-time.After(outputFlushTimeout + lateness):
		t.Fatal("closeOutputs() is still waiting on an output that never closes")
	}

	if elapsed := time.Since(start); elapsed < outputFlushTimeout {
		t.Errorf("closeOutputs() gave up after %s, before the %s timeout", elapsed, outputFlushTimeout)
	}
	if !quick.isClosed() {
		t.Error("the healthy output was not closed")
	}
	if stuck.isClosed() {
		t.Error("the stuck output reports closed")
	}
}
