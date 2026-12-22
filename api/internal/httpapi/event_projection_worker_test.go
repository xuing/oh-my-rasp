package httpapi

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"testing"
	"time"
)

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(bytes.NewBuffer(nil), nil))
}

type countingReconciler struct{ passes chan struct{} }

func (r countingReconciler) ReconcileEventProjection(context.Context) (int, error) {
	r.passes <- struct{}{}
	return 0, errors.New("analytics is down")
}

// The worker reconciles at once when it starts, again every interval whatever
// the last pass answered, and stops with its context.
func TestEventProjectionWorkerReconcilesEveryInterval(t *testing.T) {
	reconciler := countingReconciler{passes: make(chan struct{})}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		NewEventProjectionWorker(reconciler, discardLogger(), 10*time.Millisecond).Run(ctx)
		close(done)
	}()
	for range 3 {
		select {
		case <-reconciler.passes:
		case <-time.After(5 * time.Second):
			t.Fatal("expected a reconcile pass every interval")
		}
	}
	cancel()
	for {
		select {
		case <-reconciler.passes:
		case <-done:
			return
		case <-time.After(5 * time.Second):
			t.Fatal("expected the worker to stop with its context")
		}
	}
}
