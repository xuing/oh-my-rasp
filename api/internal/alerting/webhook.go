package alerting

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"syscall"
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

// webhookError is why a request to a webhook failed, worded for delivery
// history, which people who may not see the target read: it names the target
// by scheme and host only, because the rest of a webhook URL often carries a
// credential. Permanent failures are not retried.
type webhookError struct {
	reason    string
	permanent bool
}

func (e *webhookError) Error() string { return e.reason }

func isPermanentDeliveryError(err error) bool {
	var failure *webhookError
	return errors.As(err, &failure) && failure.permanent
}

// blockedAddressError is the dialer refusing an address webhooks may not
// reach. It does not say which: the address a host resolved to inside the
// network is not for readers who may not see the target.
type blockedAddressError struct{}

func (e *blockedAddressError) Error() string { return "blocked address" }

// redirectError is a redirect answer, which webhooks do not follow.
type redirectError struct{ status int }

func (e *redirectError) Error() string { return fmt.Sprintf("redirect (HTTP %d)", e.status) }

// Webhook posts JSON to webhook targets. Both the delivery worker and
// the target test use it, so a test reaches exactly what a delivery would:
// private addresses are refused when the target is dialled (hostnames are
// resolved first, so DNS cannot point past the check), redirects are not
// followed, and one request is bounded by the request timeout.
type Webhook struct {
	client       *http.Client
	lookupIPAddr func(ctx context.Context, host string) ([]net.IPAddr, error)
}

// newWebhook builds the sender for options NewWorker
// checked, or for defaultOptions.
func newWebhook(opts Options) *Webhook {
	sender := &Webhook{lookupIPAddr: net.DefaultResolver.LookupIPAddr}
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
// there was none. A 2xx answer is success; every failure is a *webhookError.
// A redirect or a client error other than 408 and 429 is permanent, since
// retrying cannot fix it.
func (w *Webhook) post(ctx context.Context, target string, payload map[string]any) (int, error) {
	parsed, err := url.Parse(target)
	if err != nil || parsed.Host == "" {
		return 0, &webhookError{reason: "the target is not a valid web address", permanent: true}
	}
	origin := "the " + parsed.Scheme + " target " + parsed.Host
	body, err := json.Marshal(payload)
	if err != nil {
		return 0, &webhookError{reason: "the notification could not be encoded", permanent: true}
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return 0, &webhookError{reason: origin + " is not a valid web address", permanent: true}
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("User-Agent", "ohmyrasp-alert-delivery")
	response, err := w.client.Do(request)
	if err != nil {
		return 0, requestFailure(origin, err)
	}
	defer response.Body.Close()
	status := response.StatusCode
	switch {
	case status >= 200 && status <= 299:
		return status, nil
	case status >= 400 && status <= 499 && status != http.StatusRequestTimeout && status != http.StatusTooManyRequests:
		return status, &webhookError{reason: fmt.Sprintf("%s answered HTTP %d", origin, status), permanent: true}
	}
	return status, &webhookError{reason: fmt.Sprintf("%s answered HTTP %d", origin, status)}
}

// requestFailure words a request that got no usable answer by what went wrong,
// never by the error text: net/http writes the whole URL into its errors.
func requestFailure(origin string, err error) *webhookError {
	var (
		redirect   *redirectError
		blocked    *blockedAddressError
		dnsErr     *net.DNSError
		timeout    interface{ Timeout() bool }
		verify     *tls.CertificateVerificationError
		header     tls.RecordHeaderError
		alert      tls.AlertError
		unknownCA  x509.UnknownAuthorityError
		wrongHost  x509.HostnameError
		badCert    x509.CertificateInvalidError
		connection *net.OpError
	)
	switch {
	case errors.As(err, &redirect):
		return &webhookError{reason: fmt.Sprintf("%s answered with a redirect (HTTP %d), which is not followed", origin, redirect.status), permanent: true}
	case errors.As(err, &blocked):
		return &webhookError{reason: origin + " is at a blocked address", permanent: true}
	case errors.Is(err, context.DeadlineExceeded) || errors.As(err, &timeout) && timeout.Timeout():
		return &webhookError{reason: origin + " did not answer in time"}
	case errors.As(err, &dnsErr):
		return &webhookError{reason: origin + " could not be resolved"}
	case errors.As(err, &verify) || errors.As(err, &header) || errors.As(err, &alert) ||
		errors.As(err, &unknownCA) || errors.As(err, &wrongHost) || errors.As(err, &badCert):
		return &webhookError{reason: origin + " failed the TLS handshake"}
	case errors.Is(err, syscall.ECONNREFUSED):
		return &webhookError{reason: origin + " refused the connection"}
	case errors.As(err, &connection) && connection.Op == "dial":
		return &webhookError{reason: origin + " could not be reached"}
	}
	return &webhookError{reason: "the request to " + origin + " failed"}
}

// DefaultWebhook is the sender a worker with default options uses.
func DefaultWebhook() *Webhook { return newWebhook(defaultOptions) }

// SendTest posts a sample notification, marked as a test, to target and
// returns the answer's status code, 0 when there was none.
func (w *Webhook) SendTest(ctx context.Context, target string, at time.Time) (int, error) {
	payload := webhookPayload(control.AlertDelivery{
		ID: "test", AlertRuleName: "OhMyRASP test notification", EventID: "test", EventType: "attack", Severity: "high", CreatedAt: at,
	})
	payload["test"] = true
	return w.post(ctx, target, payload)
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
		return nil, &redirectError{status: resp.StatusCode}
	}
	return resp, nil
}

func (w *Webhook) safeDialContext(dialer *net.Dialer) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		if parsed, err := netip.ParseAddr(host); err == nil {
			if isBlockedWebhookIP(parsed) {
				return nil, &blockedAddressError{}
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(parsed.Unmap().String(), port))
		}
		resolved, err := w.lookupIPAddr(ctx, host)
		if err != nil {
			return nil, err
		}
		if len(resolved) == 0 {
			return nil, &net.DNSError{Err: "no addresses", Name: host, IsNotFound: true}
		}
		allowed := make([]netip.Addr, 0, len(resolved))
		for _, ipAddr := range resolved {
			addr, ok := netip.AddrFromSlice(ipAddr.IP)
			if !ok {
				continue
			}
			addr = addr.Unmap()
			if isBlockedWebhookIP(addr) {
				return nil, &blockedAddressError{}
			}
			allowed = append(allowed, addr)
		}
		if len(allowed) == 0 {
			return nil, &net.DNSError{Err: "no valid addresses", Name: host, IsNotFound: true}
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
