package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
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

// webhookSender posts JSON to webhook targets. Both the delivery worker and
// the target test use it, so a test reaches exactly what a delivery would:
// private addresses are refused when the target is dialled (hostnames are
// resolved first, so DNS cannot point past the check), redirects are not
// followed, and one request is bounded by the request timeout.
type webhookSender struct {
	client       *http.Client
	lookupIPAddr func(ctx context.Context, host string) ([]net.IPAddr, error)
}

func newWebhookSender(opts AlertDeliveryWorkerOptions) *webhookSender {
	if opts.RequestTimeout <= 0 {
		opts.RequestTimeout = 5 * time.Second
	}
	sender := &webhookSender{lookupIPAddr: net.DefaultResolver.LookupIPAddr}
	baseDialer := &net.Dialer{
		Timeout:   opts.RequestTimeout,
		KeepAlive: 30 * time.Second,
	}
	dialFn := opts.DialContext
	if dialFn == nil {
		if opts.AllowPrivateTargets {
			dialFn = baseDialer.DialContext
		} else {
			dialFn = sender.safeDialContext(baseDialer)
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
	sender.client = &http.Client{
		Timeout:   opts.RequestTimeout,
		Transport: noRedirectRoundTripper{base: transport},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return sender
}

// post sends the payload and returns the status code of the answer, 0 when
// there was none. A 2xx answer is success; a redirect or a client error other
// than 408 and 429 is a permanentDeliveryError, which retrying cannot fix.
func (w *webhookSender) post(ctx context.Context, target string, payload map[string]any) (int, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return 0, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return 0, &permanentDeliveryError{err: err}
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("User-Agent", "ohmyrasp-alert-delivery")
	response, err := w.client.Do(request)
	if err != nil {
		return 0, err
	}
	defer response.Body.Close()
	status := response.StatusCode
	switch {
	case status >= 200 && status <= 299:
		return status, nil
	case status >= 300 && status <= 399:
		return status, &permanentDeliveryError{err: fmt.Errorf("webhook redirect blocked (HTTP %d)", status)}
	case status >= 400 && status <= 499 && status != http.StatusRequestTimeout && status != http.StatusTooManyRequests:
		return status, &permanentDeliveryError{err: fmt.Errorf("webhook returned HTTP %d", status)}
	}
	return status, fmt.Errorf("webhook returned HTTP %d", status)
}

// WithAlertWebhook configures the transport that alert target tests use with
// the delivery worker's options, so a test and a delivery behave alike.
func (s *Server) WithAlertWebhook(opts AlertDeliveryWorkerOptions) *Server {
	s.webhook = newWebhookSender(opts)
	return s
}

// webhookPayload is the notification a webhook receives.
func webhookPayload(delivery control.AlertDelivery) map[string]any {
	return map[string]any{
		"id":              delivery.ID,
		"alert_rule_id":   delivery.AlertRuleID,
		"alert_rule_name": delivery.AlertRuleName,
		"event_id":        delivery.EventID,
		"event_type":      delivery.EventType,
		"severity":        delivery.Severity,
		"created_at":      delivery.CreatedAt.UTC().Format(time.RFC3339Nano),
	}
}

// describeWebhookError words a failed request without the target URL, which
// net/http puts in its errors and which may carry a credential.
func describeWebhookError(err error) string {
	var timeout interface{ Timeout() bool }
	if errors.Is(err, context.DeadlineExceeded) || errors.As(err, &timeout) && timeout.Timeout() {
		return "the target did not answer in time"
	}
	for {
		var urlErr *url.Error
		if !errors.As(err, &urlErr) {
			return err.Error()
		}
		err = urlErr.Err
	}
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

func (w *webhookSender) safeDialContext(dialer *net.Dialer) func(ctx context.Context, network, addr string) (net.Conn, error) {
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
