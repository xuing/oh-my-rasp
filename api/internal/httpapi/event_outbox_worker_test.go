package httpapi

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"testing"
	"time"
)

type fakeOutboxDrainer struct {
	mu         sync.Mutex
	calls      int
	batchSizes []int
	drained    int
	err        error
}

func (f *fakeOutboxDrainer) DrainEventOutbox(_ context.Context, limit int) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.batchSizes = append(f.batchSizes, limit)
	return f.drained, f.err
}

func (f *fakeOutboxDrainer) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func TestEventOutboxWorkerProcessOncePassesBatchSize(t *testing.T) {
	drainer := &fakeOutboxDrainer{drained: 4}
	worker := NewEventOutboxWorker(drainer, discardLogger(), EventOutboxWorkerOptions{BatchSize: 25})

	drained, err := worker.ProcessOnce(context.Background())
	if err != nil {
		t.Fatalf("process once: %v", err)
	}
	if drained != 4 {
		t.Fatalf("expected 4 drained events, got %d", drained)
	}
	if len(drainer.batchSizes) != 1 || drainer.batchSizes[0] != 25 {
		t.Fatalf("expected drain to use configured batch size, got %#v", drainer.batchSizes)
	}
}

func TestEventOutboxWorkerProcessOncePropagatesError(t *testing.T) {
	sentinel := errors.New("clickhouse unavailable")
	worker := NewEventOutboxWorker(&fakeOutboxDrainer{err: sentinel}, discardLogger(), EventOutboxWorkerOptions{})
	if _, err := worker.ProcessOnce(context.Background()); !errors.Is(err, sentinel) {
		t.Fatalf("expected drain error to propagate, got %v", err)
	}
}

func TestEventOutboxWorkerRunTicks(t *testing.T) {
	drainer := &fakeOutboxDrainer{}
	worker := NewEventOutboxWorker(drainer, discardLogger(), EventOutboxWorkerOptions{Interval: time.Millisecond})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		worker.Run(ctx)
		close(done)
	}()

	deadline := time.After(2 * time.Second)
	for drainer.callCount() < 2 {
		select {
		case <-deadline:
			cancel()
			t.Fatalf("worker did not tick at least twice, got %d calls", drainer.callCount())
		case <-time.After(time.Millisecond):
		}
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("worker did not stop after context cancellation")
	}
}

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(bytes.NewBuffer(nil), nil))
}

type fakeLeasedOutboxDrainer struct {
	mu       sync.Mutex
	workerID string
	limit    int
	leaseTTL time.Duration
	drained  int
	err      error
}

func (f *fakeLeasedOutboxDrainer) DrainEventOutbox(_ context.Context, _ int) (int, error) {
	return 0, errors.New("expected leased drain method to be used")
}

func (f *fakeLeasedOutboxDrainer) DrainEventOutboxWithLease(_ context.Context, workerID string, limit int, leaseTTL time.Duration) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.workerID = workerID
	f.limit = limit
	f.leaseTTL = leaseTTL
	return f.drained, f.err
}

func TestEventOutboxWorkerUsesLeasedDrainWhenSupported(t *testing.T) {
	drainer := &fakeLeasedOutboxDrainer{drained: 7}
	worker := NewEventOutboxWorker(drainer, discardLogger(), EventOutboxWorkerOptions{
		BatchSize: 40,
		WorkerID:  "outbox-pod-1",
		LeaseTTL:  45 * time.Second,
	})
	drained, err := worker.ProcessOnce(context.Background())
	if err != nil {
		t.Fatalf("process once: %v", err)
	}
	if drained != 7 {
		t.Fatalf("expected 7 drained events, got %d", drained)
	}
	if drainer.workerID != "outbox-pod-1" || drainer.limit != 40 || drainer.leaseTTL != 45*time.Second {
		t.Fatalf("unexpected leased drain args: worker=%q limit=%d ttl=%v", drainer.workerID, drainer.limit, drainer.leaseTTL)
	}
}

type fakePurgingDrainer struct {
	fakeOutboxDrainer
	purges []string
}

func (f *fakePurgingDrainer) ProcessEventPurges(_ context.Context, workerID string, limit int, leaseTTL time.Duration) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.purges = append(f.purges, fmt.Sprintf("%s/%d/%s", workerID, limit, leaseTTL))
	return 2, nil
}

// The worker finishes due purges with its own identity, batch and lease when
// its drainer can; a drainer that cannot purge is left alone.
func TestEventOutboxWorkerFinishesPurges(t *testing.T) {
	drainer := &fakePurgingDrainer{}
	worker := NewEventOutboxWorker(drainer, discardLogger(), EventOutboxWorkerOptions{BatchSize: 25, WorkerID: "worker-7", LeaseTTL: 45 * time.Second})
	finished, err := worker.ProcessPurgesOnce(context.Background())
	if err != nil || finished != 2 || len(drainer.purges) != 1 || drainer.purges[0] != "worker-7/25/45s" {
		t.Fatalf("expected one purge pass as worker-7/25/45s, got %v finished %d (%v)", drainer.purges, finished, err)
	}
	plain := NewEventOutboxWorker(&fakeOutboxDrainer{}, discardLogger(), EventOutboxWorkerOptions{})
	if finished, err := plain.ProcessPurgesOnce(context.Background()); err != nil || finished != 0 {
		t.Fatalf("expected no purges without a purger, got %d (%v)", finished, err)
	}
}

// purgingDrainer is a drainer that also finishes purges and signals each time
// the worker asks it to.
type purgingDrainer struct {
	fakeOutboxDrainer
	asked chan string
	err   error
}

func (p *purgingDrainer) ProcessEventPurges(_ context.Context, workerID string, limit int, _ time.Duration) (int, error) {
	p.asked <- fmt.Sprintf("%s/%d", workerID, limit)
	return 0, p.err
}

// The worker's loop runs purge jobs as well as the outbox drain, on every tick
// and whether or not the previous purge failed.
func TestEventOutboxWorkerRunProcessesPurges(t *testing.T) {
	drainer := &purgingDrainer{asked: make(chan string, 16), err: errors.New("analytics down")}
	worker := NewEventOutboxWorker(drainer, discardLogger(), EventOutboxWorkerOptions{Interval: time.Millisecond, BatchSize: 7, WorkerID: "worker-x"})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		worker.Run(ctx)
		close(done)
	}()
	for range 2 {
		select {
		case asked := <-drainer.asked:
			if asked != "worker-x/7" {
				t.Fatalf("expected the purge run under the worker's id and batch size, got %q", asked)
			}
		case <-time.After(2 * time.Second):
			cancel()
			t.Fatal("the run loop did not process purges on two ticks")
		}
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("worker did not stop after cancel")
	}
	if drainer.callCount() < 2 {
		t.Fatalf("expected the outbox to be drained on each tick too, got %d drains", drainer.callCount())
	}
}
