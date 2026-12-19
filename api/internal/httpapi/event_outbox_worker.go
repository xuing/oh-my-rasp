package httpapi

import (
	"context"
	"log/slog"
	"strings"
	"time"
)

// EventOutboxDrainer replays events that were persisted to the durable outbox
// but not yet delivered to ClickHouse analytics (for example after a transient
// ClickHouse outage during ingest). It is implemented by the postgres store.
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

// EventPurger finishes purges: it deletes purged events from analytics, again
// once no delivery that held them can still land, and then clears their stored
// payload. It is implemented by the postgres store.
type EventPurger interface {
	ProcessEventPurges(ctx context.Context, workerID string, limit int, leaseTTL time.Duration) (int, error)
}

type EventOutboxWorkerOptions struct {
	Interval  time.Duration
	BatchSize int
	WorkerID  string
	LeaseTTL  time.Duration
}

// EventOutboxWorker periodically drains the event ingest outbox so a single
// ClickHouse blip no longer permanently loses events from analytics, and
// finishes queued purges when its drainer is also an EventPurger. It mirrors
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
		opts.WorkerID = defaultWorkerID("outbox")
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
		if drained, err := w.ProcessOnce(ctx); err != nil && ctx.Err() == nil {
			w.logger.Warn("event outbox drain failed", "error", err)
		} else if drained > 0 {
			w.logger.Info("event outbox drained", "count", drained)
		}
		if finished, err := w.ProcessPurgesOnce(ctx); err != nil && ctx.Err() == nil {
			w.logger.Warn("event purge failed", "error", err)
		} else if finished > 0 {
			w.logger.Info("event purges finished", "count", finished)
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

// ProcessPurgesOnce runs the purge jobs that are due, up to one batch, and
// returns how many finished.
func (w *EventOutboxWorker) ProcessPurgesOnce(ctx context.Context) (int, error) {
	purger, ok := w.drainer.(EventPurger)
	if !ok {
		return 0, nil
	}
	return purger.ProcessEventPurges(ctx, w.opts.WorkerID, w.opts.BatchSize, w.opts.LeaseTTL)
}
