package httpapi

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
)

// alertDispatchMargin is how long the store may take to answer the worker
// before a request starts, and again to record its outcome after it ends: a
// send reserves its delivery for one request and two margins.
const alertDispatchMargin = 5 * time.Second

// alertDeliveryDefaults are the options a worker takes where it is given none.
var alertDeliveryDefaults = AlertDeliveryWorkerOptions{
	Interval:       10 * time.Second,
	RequestTimeout: 5 * time.Second,
	BatchSize:      5,
	LeaseTTL:       60 * time.Second,
	MaxAttempts:    5,
	RetryBaseDelay: 10 * time.Second,
	MaxRetryDelay:  5 * time.Minute,
}

type AlertDeliveryWorkerOptions struct {
	Interval       time.Duration
	RequestTimeout time.Duration
	BatchSize      int
	WorkerID       string
	LeaseTTL       time.Duration
	MaxAttempts    int
	RetryBaseDelay time.Duration
	MaxRetryDelay  time.Duration
	// AllowPrivateTargets permits delivering webhooks to loopback/private IPs.
	// Strictly false by default in production; set only in tests using local servers.
	AllowPrivateTargets bool
	// DialContext overrides the transport dialer when non-nil (for tests).
	DialContext func(ctx context.Context, network, addr string) (net.Conn, error)
	// Now is the clock the worker times its sends by, time.Now when nil (tests
	// share the store's).
	Now func() time.Time
}

type AlertDeliveryWorker struct {
	*webhookSender
	store  control.Store
	logger *slog.Logger
	opts   AlertDeliveryWorkerOptions
}

func defaultWorkerID(prefix string) string {
	host, err := os.Hostname()
	host = strings.TrimSpace(host)
	if err != nil || host == "" {
		host = "api"
	}
	return fmt.Sprintf("%s-%s-%s", prefix, host, control.NewID("w"))
}

// NewAlertDeliveryWorker builds a worker, and the sender it shares with
// alert target tests, from options whose zero members take their defaults.
// It refuses options it cannot run with: a negative duration, a request
// timeout the lease does not exceed, or one too long to add the margin to.
func NewAlertDeliveryWorker(store control.Store, logger *slog.Logger, opts AlertDeliveryWorkerOptions) (*AlertDeliveryWorker, error) {
	if logger == nil {
		logger = slog.Default()
	}
	defaults := alertDeliveryDefaults
	for _, duration := range []struct {
		name          string
		value         *time.Duration
		defaultsValue time.Duration
	}{
		{"interval", &opts.Interval, defaults.Interval},
		{"request timeout", &opts.RequestTimeout, defaults.RequestTimeout},
		{"lease", &opts.LeaseTTL, defaults.LeaseTTL},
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
	if opts.RequestTimeout > math.MaxInt64-2*alertDispatchMargin {
		return nil, fmt.Errorf("the alert delivery request timeout (%s) is too long to add two %s margins to", opts.RequestTimeout, alertDispatchMargin)
	}
	if opts.RequestTimeout >= opts.LeaseTTL {
		return nil, fmt.Errorf("the alert delivery request timeout (%s) must be shorter than the lease (%s)", opts.RequestTimeout, opts.LeaseTTL)
	}
	if opts.BatchSize <= 0 {
		opts.BatchSize = defaults.BatchSize
	}
	// A batch is sent one delivery after another, and a delivery whose claim
	// ran out before its turn is refused and waits for another claim, so the
	// batch is cut to what one lease can usually cover.
	opts.BatchSize = max(1, min(opts.BatchSize, int((opts.LeaseTTL-opts.RequestTimeout)/opts.RequestTimeout)))
	if opts.MaxAttempts <= 0 {
		opts.MaxAttempts = defaults.MaxAttempts
	}
	if strings.TrimSpace(opts.WorkerID) == "" {
		opts.WorkerID = defaultWorkerID("alert")
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	return &AlertDeliveryWorker{
		webhookSender: newWebhookSender(opts),
		store:         store,
		logger:        logger,
		opts:          opts,
	}, nil
}

func (w *AlertDeliveryWorker) Run(ctx context.Context) {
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

func (w *AlertDeliveryWorker) ProcessOnce(ctx context.Context) (int, error) {
	claimToken := fmt.Sprintf("%s:%s", w.opts.WorkerID, control.NewID("clm"))
	deliveries, err := w.store.ClaimAlertDeliveries(ctx, claimToken, w.opts.BatchSize, w.opts.LeaseTTL)
	if err != nil {
		return 0, err
	}
	processed := 0
	reservation := w.opts.RequestTimeout + 2*alertDispatchMargin
	for _, delivery := range deliveries {
		// The store reserves the delivery from a moment after this one, so on
		// this worker's clock the reservation lasts at least until
		// reservedUntil, however long the store takes to answer.
		reservedUntil := w.opts.Now().Add(reservation)
		// The delivery may have been cancelled or reclaimed since the claim; only
		// the store knows, and it refuses from here on to cancel what we send.
		if err := w.store.BeginAlertDispatch(ctx, claimToken, delivery.ID, reservation); err != nil {
			if errors.Is(err, control.ErrLeaseLost) {
				w.logger.Info("alert delivery was cancelled or reclaimed before it was sent", "delivery_id", delivery.ID, "worker_id", w.opts.WorkerID)
				continue
			}
			return processed, err
		}
		// The request has to end, and its outcome be recorded, before the
		// reservation does, or another worker may send the delivery too. One
		// that cannot have its whole timeout is not started: the reservation
		// runs out unused and the delivery is claimed and sent again.
		sendFor := reservedUntil.Sub(w.opts.Now()) - alertDispatchMargin
		if sendFor < w.opts.RequestTimeout {
			w.logger.Warn("alert delivery was not sent: the store answered too late for the request to fit its reservation", "delivery_id", delivery.ID, "worker_id", w.opts.WorkerID)
			continue
		}
		sendCtx, cancel := context.WithTimeout(ctx, sendFor)
		status, lastError, retryAfter := w.deliver(sendCtx, delivery)
		cancel()
		if _, err := w.store.CompleteAlertDelivery(ctx, claimToken, delivery.ID, status, lastError, retryAfter); err != nil {
			if errors.Is(err, control.ErrLeaseLost) {
				w.logger.Warn("alert delivery lease lost before completion", "delivery_id", delivery.ID, "worker_id", w.opts.WorkerID)
				continue
			}
			return processed, err
		}
		processed++
	}
	return processed, nil
}

// deliver sends one delivery and returns its outcome for the store: the
// status, the error to record, and for a retry how long to wait. The error is
// recorded as sanitized and shown to readers who may not see the target, so
// it is only ever a fixed text or a webhookError's reason.
func (w *AlertDeliveryWorker) deliver(ctx context.Context, delivery control.AlertDelivery) (string, string, time.Duration) {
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
		attempt := delivery.Attempts + 1
		if attempt >= w.opts.MaxAttempts {
			return "failed", reason, 0
		}
		return "queued", reason, w.retryDelay(attempt)
	}
	return "delivered", "", 0
}

func (w *AlertDeliveryWorker) retryDelay(attempt int) time.Duration {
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
