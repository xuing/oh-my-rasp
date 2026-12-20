package httpapi

import (
	"context"
	"log/slog"
	"time"
)

// EventProjectionReconciler brings analytics to what the event store holds:
// it rebuilds every month whose events changed since analytics last held
// them and returns how many it rebuilt. The postgres store implements it.
type EventProjectionReconciler interface {
	ReconcileEventProjection(ctx context.Context) (int, error)
}

// EventProjectionWorker reconciles the event projection every interval, so
// analytics converges to the events within an interval of a change. Every
// replica runs one; the store lets one reconcile at a time.
type EventProjectionWorker struct {
	reconciler EventProjectionReconciler
	logger     *slog.Logger
	interval   time.Duration
}

func NewEventProjectionWorker(reconciler EventProjectionReconciler, logger *slog.Logger, interval time.Duration) *EventProjectionWorker {
	if logger == nil {
		logger = slog.Default()
	}
	if interval <= 0 {
		interval = 15 * time.Second
	}
	return &EventProjectionWorker{reconciler: reconciler, logger: logger, interval: interval}
}

func (w *EventProjectionWorker) Run(ctx context.Context) {
	ticker := time.NewTicker(w.interval)
	defer ticker.Stop()
	for {
		rebuilt, err := w.reconciler.ReconcileEventProjection(ctx)
		if err != nil && ctx.Err() == nil {
			w.logger.Warn("event projection reconcile failed", "error", err)
		} else if rebuilt > 0 {
			w.logger.Info("event projection months rebuilt", "count", rebuilt)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
