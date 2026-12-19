package httpapi

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
)

const (
	defaultAlertDeliveryBatchSize      = 5
	defaultAlertDeliveryMaxAttempts    = 5
	defaultAlertDeliveryRetryBaseDelay = 10 * time.Second
	defaultAlertDeliveryMaxRetryDelay  = 5 * time.Minute
	// alertDispatchMargin is how much longer than one request a send's lease
	// lasts, for the store to record the outcome before the lease runs out.
	alertDispatchMargin = 5 * time.Second
)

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

func NewAlertDeliveryWorker(store control.Store, logger *slog.Logger, opts AlertDeliveryWorkerOptions) *AlertDeliveryWorker {
	if logger == nil {
		logger = slog.Default()
	}
	if opts.Interval <= 0 {
		opts.Interval = 10 * time.Second
	}
	if opts.RequestTimeout <= 0 {
		opts.RequestTimeout = 5 * time.Second
	}
	if opts.BatchSize <= 0 {
		opts.BatchSize = defaultAlertDeliveryBatchSize
	}
	if strings.TrimSpace(opts.WorkerID) == "" {
		opts.WorkerID = defaultWorkerID("alert")
	}
	if opts.LeaseTTL <= 0 {
		opts.LeaseTTL = 60 * time.Second
		if minLease := opts.RequestTimeout * 2; minLease > opts.LeaseTTL {
			opts.LeaseTTL = minLease
		}
	}
	// A batch is sent one delivery after another, and a delivery whose claim
	// ran out before its turn is refused and waits for another claim, so the
	// batch is cut to what one lease can usually cover.
	if maxSafeBatch := int((opts.LeaseTTL - opts.RequestTimeout) / opts.RequestTimeout); maxSafeBatch < 1 {
		opts.BatchSize = 1
	} else if opts.BatchSize > maxSafeBatch {
		opts.BatchSize = maxSafeBatch
	}
	if opts.MaxAttempts <= 0 {
		opts.MaxAttempts = defaultAlertDeliveryMaxAttempts
	}
	if opts.RetryBaseDelay <= 0 {
		opts.RetryBaseDelay = defaultAlertDeliveryRetryBaseDelay
	}
	if opts.MaxRetryDelay <= 0 {
		opts.MaxRetryDelay = defaultAlertDeliveryMaxRetryDelay
	}
	return &AlertDeliveryWorker{
		webhookSender: newWebhookSender(opts),
		store:         store,
		logger:        logger,
		opts:          opts,
	}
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
	for _, delivery := range deliveries {
		// The delivery may have been cancelled or reclaimed since the claim; only
		// the store knows, and it refuses from here on to cancel what we send.
		if err := w.store.BeginAlertDispatch(ctx, claimToken, delivery.ID, w.opts.RequestTimeout+alertDispatchMargin); err != nil {
			if errors.Is(err, control.ErrLeaseLost) {
				w.logger.Info("alert delivery was cancelled or reclaimed before it was sent", "delivery_id", delivery.ID, "worker_id", w.opts.WorkerID)
				continue
			}
			return processed, err
		}
		status, lastError, retryAfter := w.deliver(ctx, delivery)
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
// status, the error to record, and for a retry how long to wait.
func (w *AlertDeliveryWorker) deliver(ctx context.Context, delivery control.AlertDelivery) (string, string, time.Duration) {
	target := strings.TrimSpace(delivery.Target)
	parsed, err := url.Parse(target)
	if err != nil || parsed.Scheme == "" || parsed.Hostname() == "" {
		return "failed", "alert target must be an http or https webhook URL", 0
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return "failed", fmt.Sprintf("unsupported alert target scheme %q", parsed.Scheme), 0
	}
	if _, err := w.post(ctx, target, webhookPayload(delivery)); err != nil {
		// Deliveries are listed to people who may not see the target, so the
		// stored error never carries the URL the HTTP client puts in its own.
		reason := describeWebhookError(err)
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
