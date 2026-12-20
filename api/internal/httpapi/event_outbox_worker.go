package httpapi

import (
	"context"
	"log/slog"
	"strings"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
)

// EventOutboxDrainer projects events that were persisted to the durable outbox
// but not yet acknowledged by ClickHouse analytics (for example after a
// transient ClickHouse outage during ingest). It is implemented by the
// postgres store.
type EventOutboxDrainer interface {
	DrainEventOutbox(ctx context.Context, limit int) (int, error)
}

// LeasedEventOutboxDrainer extends EventOutboxDrainer with explicit worker ID
// and lease TTL so multiple API replicas can drain the outbox concurrently
// without duplicating batches.
type LeasedEventOutboxDrainer interface {
	EventOutboxDrainer
	DrainEventOutboxWithLease(ctx context.Context, workerID string, limit int, leaseTTL time.Duration) (int, error)
}

// EventRetractor finishes purges: it retracts purged events from analytics
// until analytics acknowledges it. It is implemented by the postgres store.
type EventRetractor interface {
	ProcessEventRetractions(ctx context.Context, workerID string, limit int, leaseTTL time.Duration) (int, error)
}

type EventOutboxWorkerOptions struct {
	Interval  time.Duration
	BatchSize int
	WorkerID  string
	LeaseTTL  time.Duration
}

// EventOutboxWorker periodically drains the event ingest outbox so a single
// ClickHouse blip no longer permanently loses events from analytics, and
// finishes queued purges when its drainer is also an EventRetractor. It mirrors
// the AlertDeliveryWorker tick/loop structure.
type EventOutboxWorker struct {
	drainer EventOutboxDrainer
	logger  *slog.Logger
	opts    EventOutboxWorkerOptions
}

func NewEventOutboxWorker(drainer EventOutboxDrainer, logger *slog.Logger, opts EventOutboxWorkerOptions) *EventOutboxWorker {
	if logger == nil {
		logger = slog.Default()
	}
	if opts.Interval <= 0 {
		opts.Interval = 15 * time.Second
	}
	if opts.BatchSize <= 0 {
		opts.BatchSize = 200
	}
	if strings.TrimSpace(opts.WorkerID) == "" {
		opts.WorkerID = control.WorkerID("outbox")
	}
	if opts.LeaseTTL <= 0 {
		opts.LeaseTTL = 60 * time.Second
	}
	return &EventOutboxWorker{drainer: drainer, logger: logger, opts: opts}
}

func (w *EventOutboxWorker) Run(ctx context.Context) {
	ticker := time.NewTicker(w.opts.Interval)
	defer ticker.Stop()
	for {
		drained, err := w.ProcessOnce(ctx)
		if err != nil && ctx.Err() == nil {
			w.logger.Warn("event outbox drain failed", "error", err)
		} else if drained > 0 {
			w.logger.Info("event outbox drained", "count", drained)
		}
		if finished, err := w.ProcessRetractionsOnce(ctx); err != nil && ctx.Err() == nil {
			w.logger.Warn("event retraction failed", "error", err)
		} else if finished > 0 {
			w.logger.Info("event retractions finished", "count", finished)
		}
		// A full batch means more events are waiting, as when an upgrade
		// re-projects every stored event: go on without waiting a tick.
		if err == nil && drained >= w.opts.BatchSize && ctx.Err() == nil {
			continue
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// ProcessOnce drains a single batch and returns the number of events delivered.
func (w *EventOutboxWorker) ProcessOnce(ctx context.Context) (int, error) {
	if leased, ok := w.drainer.(LeasedEventOutboxDrainer); ok {
		return leased.DrainEventOutboxWithLease(ctx, w.opts.WorkerID, w.opts.BatchSize, w.opts.LeaseTTL)
	}
	return w.drainer.DrainEventOutbox(ctx, w.opts.BatchSize)
}

// ProcessRetractionsOnce runs the retractions that are due, up to one batch,
// and returns how many finished.
func (w *EventOutboxWorker) ProcessRetractionsOnce(ctx context.Context) (int, error) {
	retractor, ok := w.drainer.(EventRetractor)
	if !ok {
		return 0, nil
	}
	return retractor.ProcessEventRetractions(ctx, w.opts.WorkerID, w.opts.BatchSize, w.opts.LeaseTTL)
}
