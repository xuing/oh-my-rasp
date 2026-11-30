package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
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
)

var blockedWebhookPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),      // unspecified / "this network"
	netip.MustParsePrefix("10.0.0.0/8"),     // RFC1918
	netip.MustParsePrefix("100.64.0.0/10"),  // CGNAT (RFC6598)
	netip.MustParsePrefix("127.0.0.0/8"),    // IPv4 loopback
	netip.MustParsePrefix("169.254.0.0/16"), // link-local / cloud metadata
	netip.MustParsePrefix("172.16.0.0/12"),  // RFC1918
	netip.MustParsePrefix("192.168.0.0/16"), // RFC1918
	netip.MustParsePrefix("224.0.0.0/4"),    // IPv4 multicast
	netip.MustParsePrefix("240.0.0.0/4"),    // reserved / broadcast
	netip.MustParsePrefix("::/128"),         // IPv6 unspecified
	netip.MustParsePrefix("::1/128"),        // IPv6 loopback
	netip.MustParsePrefix("fc00::/7"),       // IPv6 ULA
	netip.MustParsePrefix("fe80::/10"),      // IPv6 link-local
	netip.MustParsePrefix("ff00::/8"),       // IPv6 multicast
}

type permanentDeliveryError struct {
	err error
}

func (e *permanentDeliveryError) Error() string { return e.err.Error() }
func (e *permanentDeliveryError) Unwrap() error { return e.err }

func isPermanentDeliveryError(err error) bool {
	var perm *permanentDeliveryError
	return errors.As(err, &perm)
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
}

type AlertDeliveryWorker struct {
	store        control.Store
	logger       *slog.Logger
	client       *http.Client
	now          func() time.Time
	lookupIPAddr func(ctx context.Context, host string) ([]net.IPAddr, error)
	opts         AlertDeliveryWorkerOptions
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
	// Guarantee serial worst-case execution (BatchSize * RequestTimeout) stays
	// strictly below LeaseTTL so leases never expire mid-batch under slow targets.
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
	worker := &AlertDeliveryWorker{
		store:        store,
		logger:       logger,
		now:          time.Now,
		lookupIPAddr: net.DefaultResolver.LookupIPAddr,
		opts:         opts,
	}
	baseDialer := &net.Dialer{
		Timeout:   opts.RequestTimeout,
		KeepAlive: 30 * time.Second,
	}
	dialFn := opts.DialContext
	if dialFn == nil {
		if opts.AllowPrivateTargets {
			dialFn = baseDialer.DialContext
		} else {
			dialFn = worker.safeDialContext(baseDialer)
		}
	}
	transport := &http.Transport{
		Proxy:                 nil,
		DialContext:           dialFn,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          32,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   opts.RequestTimeout,
		ExpectContinueTimeout: time.Second,
	}
	worker.client = &http.Client{
		Timeout:   opts.RequestTimeout,
		Transport: noRedirectRoundTripper{base: transport},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return worker
}

// noRedirectRoundTripper intercepts 3xx responses before net/http's Client
// attempts to parse the Location header, ensuring even malformed Location
// headers on 3xx responses fail immediately as permanent redirect blocks.
type noRedirectRoundTripper struct {
	base http.RoundTripper
}

func (rt noRedirectRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := rt.base.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 300 && resp.StatusCode <= 399 {
		_ = resp.Body.Close()
		return nil, &permanentDeliveryError{err: fmt.Errorf("webhook redirect blocked (HTTP %d)", resp.StatusCode)}
	}
	return resp, nil
}

func (w *AlertDeliveryWorker) safeDialContext(dialer *net.Dialer) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, &permanentDeliveryError{err: fmt.Errorf("invalid webhook address %q: %w", addr, err)}
		}
		if parsed, err := netip.ParseAddr(host); err == nil {
			if isBlockedWebhookIP(parsed) {
				return nil, &permanentDeliveryError{err: fmt.Errorf("webhook target IP %s is blocked", parsed.Unmap())}
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(parsed.Unmap().String(), port))
		}
		resolved, err := w.lookupIPAddr(ctx, host)
		if err != nil {
			return nil, fmt.Errorf("resolve webhook host %q: %w", host, err)
		}
		if len(resolved) == 0 {
			return nil, fmt.Errorf("resolve webhook host %q: no addresses returned", host)
		}
		allowed := make([]netip.Addr, 0, len(resolved))
		for _, ipAddr := range resolved {
			addr, ok := netip.AddrFromSlice(ipAddr.IP)
			if !ok {
				continue
			}
			addr = addr.Unmap()
			if isBlockedWebhookIP(addr) {
				return nil, &permanentDeliveryError{err: fmt.Errorf("webhook target %q resolved to blocked IP %s", host, addr)}
			}
			allowed = append(allowed, addr)
		}
		if len(allowed) == 0 {
			return nil, fmt.Errorf("resolve webhook host %q: no valid IP addresses", host)
		}
		var lastErr error
		for _, ip := range allowed {
			conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if err == nil {
				return conn, nil
			}
			lastErr = err
		}
		return nil, lastErr
	}
}

func isBlockedWebhookIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	addr = addr.Unmap()
	if addr.IsLoopback() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsInterfaceLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified() {
		return true
	}
	for _, prefix := range blockedWebhookPrefixes {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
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
		status, lastError, deliveredAt, nextAttemptAt := w.deliver(ctx, delivery)
		if _, err := w.store.CompleteAlertDelivery(ctx, claimToken, delivery.ID, status, lastError, deliveredAt, nextAttemptAt); err != nil {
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

func (w *AlertDeliveryWorker) deliver(ctx context.Context, delivery control.AlertDelivery) (string, string, *time.Time, *time.Time) {
	target := strings.TrimSpace(delivery.Target)
	parsed, err := url.Parse(target)
	if err != nil || parsed.Scheme == "" || parsed.Hostname() == "" {
		return "failed", "alert target must be an http or https webhook URL", nil, nil
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return "failed", fmt.Sprintf("unsupported alert target scheme %q", parsed.Scheme), nil, nil
	}
	if err := w.postWebhook(ctx, target, delivery); err != nil {
		if isPermanentDeliveryError(err) {
			return "failed", err.Error(), nil, nil
		}
		attempt := delivery.Attempts + 1
		if attempt >= w.opts.MaxAttempts {
			return "failed", err.Error(), nil, nil
		}
		nextAttempt := w.now().UTC().Add(w.retryDelay(attempt))
		return "queued", err.Error(), nil, &nextAttempt
	}
	deliveredAt := w.now().UTC()
	return "delivered", "", &deliveredAt, nil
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

func (w *AlertDeliveryWorker) postWebhook(ctx context.Context, target string, delivery control.AlertDelivery) error {
	payload := map[string]any{
		"id":              delivery.ID,
		"alert_rule_id":   delivery.AlertRuleID,
		"alert_rule_name": delivery.AlertRuleName,
		"event_id":        delivery.EventID,
		"event_type":      delivery.EventType,
		"severity":        delivery.Severity,
		"created_at":      delivery.CreatedAt.UTC().Format(time.RFC3339Nano),
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return &permanentDeliveryError{err: err}
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("User-Agent", "ohmyrasp-alert-delivery")
	response, err := w.client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode >= 200 && response.StatusCode <= 299 {
		return nil
	}
	if response.StatusCode >= 300 && response.StatusCode <= 399 {
		return &permanentDeliveryError{err: fmt.Errorf("webhook redirect blocked (HTTP %d)", response.StatusCode)}
	}
	if response.StatusCode >= 400 && response.StatusCode <= 499 &&
		response.StatusCode != http.StatusRequestTimeout &&
		response.StatusCode != http.StatusTooManyRequests {
		return &permanentDeliveryError{err: fmt.Errorf("webhook returned HTTP %d", response.StatusCode)}
	}
	return fmt.Errorf("webhook returned HTTP %d", response.StatusCode)
}
