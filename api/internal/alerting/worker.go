package alerting

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
)

// dispatchMargin is how long the store may take to answer a dispatch before
// the request starts, and again to record its outcome after it ends: a
// dispatch holds its delivery for one request and two margins.
const dispatchMargin = 5 * time.Second

// defaultOptions are the options a worker takes where it is given none.
var defaultOptions = Options{
	Interval:       10 * time.Second,
	RequestTimeout: 5 * time.Second,
	MaxAttempts:    5,
	RetryBaseDelay: 10 * time.Second,
	MaxRetryDelay:  5 * time.Minute,
}

type Options struct {
	Interval       time.Duration
	RequestTimeout time.Duration
	WorkerID       string
	// MaxAttempts is how many sends a delivery gets in all, counting one
	// whose outcome was never recorded.
	MaxAttempts    int
	RetryBaseDelay time.Duration
	MaxRetryDelay  time.Duration
	// AllowPrivateTargets permits delivering webhooks to loopback/private IPs.
	// Strictly false by default in production; set only in tests using local servers.
	AllowPrivateTargets bool
	// DialContext overrides the transport dialer when non-nil (for tests).
	DialContext func(ctx context.Context, network, addr string) (net.Conn, error)
}

type Worker struct {
	*Webhook
	store  control.Store
	logger *slog.Logger
	opts   Options
	// margin is dispatchMargin; tests shorten it.
	margin time.Duration
}

// NewWorker builds a worker, and the sender it shares with
// alert target tests, from options whose zero members take their defaults.
// It refuses options it cannot run with: a negative duration, or a request
// timeout too long to add the margins to.
func NewWorker(store control.Store, logger *slog.Logger, opts Options) (*Worker, error) {
	if logger == nil {
		logger = slog.Default()
	}
	defaults := defaultOptions
	for _, duration := range []struct {
		name          string
		value         *time.Duration
		defaultsValue time.Duration
	}{
		{"interval", &opts.Interval, defaults.Interval},
		{"request timeout", &opts.RequestTimeout, defaults.RequestTimeout},
		{"retry base delay", &opts.RetryBaseDelay, defaults.RetryBaseDelay},
		{"longest retry delay", &opts.MaxRetryDelay, defaults.MaxRetryDelay},
	} {
		switch {
		case *duration.value < 0:
			return nil, fmt.Errorf("the alert delivery %s (%s) must be positive", duration.name, *duration.value)
		case *duration.value == 0:
			*duration.value = duration.defaultsValue
		}
	}
	if opts.RequestTimeout > math.MaxInt64-2*dispatchMargin {
		return nil, fmt.Errorf("the alert delivery request timeout (%s) is too long to add two %s margins to", opts.RequestTimeout, dispatchMargin)
	}
	if opts.MaxAttempts <= 0 {
		opts.MaxAttempts = defaults.MaxAttempts
	}
	if strings.TrimSpace(opts.WorkerID) == "" {
		opts.WorkerID = control.WorkerID("alert")
	}
	return &Worker{
		Webhook: newWebhook(opts),
		store:   store,
		logger:  logger,
		opts:    opts,
		margin:  dispatchMargin,
	}, nil
}

// Run sends what is due at every interval until ctx ends. It returns once the
// send in flight then, if any, has ended and been recorded, which takes no
// longer than a dispatch's lease.
func (w *Worker) Run(ctx context.Context) {
	ticker := time.NewTicker(w.opts.Interval)
	defer ticker.Stop()
	for {
		if _, err := w.ProcessOnce(ctx); err != nil && ctx.Err() == nil {
			w.logger.Warn("alert delivery processing failed", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// ProcessOnce sends the due deliveries one at a time, oldest first, until
// none is due, and returns how many sends it recorded the outcome of. It
// stops early when the store answers a dispatch too late to send it.
func (w *Worker) ProcessOnce(ctx context.Context) (int, error) {
	processed := 0
	for ctx.Err() == nil {
		outcome, err := w.sendOne(ctx)
		if err != nil {
			return processed, err
		}
		switch outcome {
		case nothingDue, answeredLate:
			return processed, nil
		case recorded:
			processed++
		}
	}
	return processed, nil
}

// sendOutcome is how one dispatch went for the worker.
type sendOutcome int

const (
	nothingDue sendOutcome = iota
	// answeredLate: the store answered the dispatch too late for the request
	// to fit in the hold, so nothing was sent.
	answeredLate
	// recorded: the request was made and its outcome recorded.
	recorded
	// unrecorded: the request was made, but the dispatch no longer held the
	// delivery when its outcome came to be recorded.
	unrecorded
)

// sendOne dispatches the oldest due delivery, sends it and records how the
// send ended.
func (w *Worker) sendOne(ctx context.Context) (sendOutcome, error) {
	token := w.opts.WorkerID + ":" + control.NewID("dsp")
	lease := w.opts.RequestTimeout + 2*w.margin
	// The store's lease starts when it commits the dispatch, after this
	// moment, so on this worker's clock the delivery is held at least until
	// heldUntil however late the answer arrives. Every deadline below is
	// counted from it, never from the answer.
	heldUntil := time.Now().Add(lease)
	delivery, found, err := w.store.DispatchAlertDelivery(ctx, control.AlertDispatch{Token: token, Lease: lease, MaxAttempts: w.opts.MaxAttempts})
	if err != nil || !found {
		return nothingDue, err
	}
	// The request has to end, and its outcome be recorded, before the hold
	// does, or another worker may send the delivery too. A request that
	// cannot have its whole timeout is not started: the lease runs out with
	// the attempt counted, and the delivery is dispatched again.
	sendBy := heldUntil.Add(-w.margin)
	if time.Until(sendBy) < w.opts.RequestTimeout {
		w.logger.Warn("alert delivery was not sent: the store answered too late for the request to fit its hold", "delivery_id", delivery.ID, "worker_id", w.opts.WorkerID)
		return answeredLate, nil
	}
	// Nothing recalls a dispatched delivery, the worker's own stop included:
	// a request cut off, or an outcome not recorded, would be sent again.
	heldCtx, cancel := context.WithDeadline(context.WithoutCancel(ctx), heldUntil)
	defer cancel()
	sendCtx, cancelSend := context.WithDeadline(heldCtx, sendBy)
	status, lastError, retryAfter := w.deliver(sendCtx, delivery)
	cancelSend()
	if _, err := w.store.CompleteAlertDelivery(heldCtx, token, delivery.ID, status, lastError, retryAfter); err != nil {
		if errors.Is(err, control.ErrLeaseLost) {
			w.logger.Warn("alert delivery outcome was not recorded: another dispatch took the delivery over, or it was erased", "delivery_id", delivery.ID, "worker_id", w.opts.WorkerID)
			return unrecorded, nil
		}
		return unrecorded, err
	}
	return recorded, nil
}

// deliver sends one delivery and returns its outcome for the store: the
// status, the error to record, and for a retry how long to wait. The error is
// recorded as sanitized and shown to readers who may not see the target, so
// it is only ever a fixed text or a webhookError's reason.
func (w *Worker) deliver(ctx context.Context, delivery control.AlertDelivery) (string, string, time.Duration) {
	target := strings.TrimSpace(delivery.Target)
	parsed, err := url.Parse(target)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Hostname() == "" {
		return "failed", "alert target must be an http or https webhook URL", 0
	}
	if _, err := w.post(ctx, target, webhookPayload(delivery)); err != nil {
		reason := "the request failed"
		var failure *webhookError
		if errors.As(err, &failure) {
			reason = failure.reason
		}
		if isPermanentDeliveryError(err) {
			return "failed", reason, 0
		}
		// The dispatch counted this attempt.
		if delivery.Attempts >= w.opts.MaxAttempts {
			return "failed", reason, 0
		}
		return "queued", reason, w.retryDelay(delivery.Attempts)
	}
	return "delivered", "", 0
}

func (w *Worker) retryDelay(attempt int) time.Duration {
	if attempt < 1 {
		attempt = 1
	}
	delay := w.opts.RetryBaseDelay
	for i := 1; i < attempt; i++ {
		if delay >= w.opts.MaxRetryDelay/2 {
			return w.opts.MaxRetryDelay
		}
		delay *= 2
	}
	if delay > w.opts.MaxRetryDelay {
		return w.opts.MaxRetryDelay
	}
	return delay
}
