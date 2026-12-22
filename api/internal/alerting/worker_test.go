package alerting

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/storage/postgrestest"
	"github.com/ohmyrasp/control-plane/internal/tenancy"
)

func TestAlertDeliveryWorkerDeliversWebhookTargets(t *testing.T) {
	store := postgrestest.Open(t, nil)
	var received map[string]any
	webhook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Fatalf("expected POST webhook, got %s", r.Method)
		}
		if r.Header.Get("Content-Type") != "application/json" {
			t.Fatalf("expected JSON content type, got %q", r.Header.Get("Content-Type"))
		}
		if err := json.NewDecoder(r.Body).Decode(&received); err != nil {
			t.Fatalf("decode webhook payload: %v", err)
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer webhook.Close()

	ctx := context.Background()
	rule, err := store.CreateAlertRule(postgrestest.AdminContext(t, store, ctx), control.AlertRule{
		Name:      "High attack webhook",
		Enabled:   true,
		EventType: "attack",
		Severity:  "high",
		Condition: "severity == high",
		Target:    webhook.URL,
	})
	if err != nil {
		t.Fatalf("create alert rule: %v", err)
	}
	event, err := store.IngestEvent(agentContext(t, store, ctx), control.SecurityEvent{
		Type:          "attack",
		ApplicationID: "app_default",
		EnvironmentID: "env_default",
		AgentID:       "agt_live",
		Severity:      "high",
		Message:       "blocked request",
	})
	if err != nil {
		t.Fatalf("ingest event: %v", err)
	}

	worker := newTestWorker(t, store, Options{
		AllowPrivateTargets: true,
	})
	processed, err := worker.ProcessOnce(ctx)
	if err != nil {
		t.Fatalf("process alert deliveries: %v", err)
	}
	if processed != 1 {
		t.Fatalf("expected one processed delivery, got %d", processed)
	}
	if received["alert_rule_id"] != rule.ID || received["event_id"] != event.ID || received["severity"] != "high" {
		t.Fatalf("unexpected webhook payload: %#v", received)
	}
	deliveries, err := store.ListAlertDeliveries(ctx, control.AlertDeliveryQuery{Scope: tenancy.All()})
	if err != nil {
		t.Fatalf("list alert deliveries: %v", err)
	}
	delivery := alertDeliveryForRule(t, deliveries, rule.ID)
	if delivery.Status != "delivered" || delivery.Attempts != 1 || delivery.DeliveredAt == nil || delivery.LastError != "" {
		t.Fatalf("expected delivered webhook delivery, got %#v", delivery)
	}
	if received["id"] != delivery.ID {
		t.Fatalf("the webhook payload names the stored delivery %s: %#v", delivery.ID, received)
	}
}

// Rules saved before targets were validated can still hold one that is not a
// web address; its deliveries fail at once, whatever the retry budget.
func TestAlertDeliveryWorkerFailsUnsupportedTargets(t *testing.T) {
	worker := newTestWorker(t, nil, Options{})
	for _, target := range []string{"webhook://security-operations", "security-operations", "ftp://hooks.example.test/a"} {
		status, lastError, retryAfter := worker.deliver(context.Background(), control.AlertDelivery{ID: "adl_1", Target: target})
		if status != "failed" || lastError == "" || retryAfter != 0 {
			t.Errorf("%q: expected an immediate failure with a reason, got %s %q %v", target, status, lastError, retryAfter)
		}
	}
}

func TestAlertDeliveryWorkerBlocksSSRFTargetsByDefault(t *testing.T) {
	var hits atomic.Int32
	localWebhook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer localWebhook.Close()

	blockedTargets := []struct {
		name   string
		target string
	}{
		{"loopback httptest", localWebhook.URL},
		{"loopback ipv6", "http://[::1]:8080/hook"},
		{"cloud metadata", "http://169.254.169.254/latest/meta-data/"},
		{"rfc1918 10/8", "http://10.0.0.1/hook"},
		{"rfc1918 172.16/12", "http://172.16.10.20/hook"},
		{"rfc1918 192.168/16", "http://192.168.1.50/hook"},
		{"cgnat", "http://100.64.0.1/hook"},
		{"ipv6 ula", "http://[fc00::1]/hook"},
		{"ipv6 link-local", "http://[fe80::1]/hook"},
		{"unspecified", "http://0.0.0.0/hook"},
		{"multicast", "http://224.0.0.1/hook"},
	}

	for _, tc := range blockedTargets {
		t.Run(tc.name, func(t *testing.T) {
			store := postgrestest.Open(t, nil)
			ctx := context.Background()
			rule, err := store.CreateAlertRule(postgrestest.AdminContext(t, store, ctx), control.AlertRule{
				Name:      tc.name,
				Enabled:   true,
				EventType: "attack",
				Severity:  "high",
				Condition: "severity == high",
				Target:    tc.target,
			})
			if err != nil {
				t.Fatalf("create alert rule: %v", err)
			}
			if _, err := store.IngestEvent(agentContext(t, store, ctx), control.SecurityEvent{
				Type:          "attack",
				ApplicationID: "app_default",
				EnvironmentID: "env_default",
				AgentID:       "agt_live",
				Severity:      "high",
				Message:       "ssrf attempt",
			}); err != nil {
				t.Fatalf("ingest event: %v", err)
			}

			// Default options strictly block private/loopback targets.
			worker := newTestWorker(t, store, Options{
				RequestTimeout: 2 * time.Second,
			})
			processed, err := worker.ProcessOnce(ctx)
			if err != nil {
				t.Fatalf("process once: %v", err)
			}
			if processed != 1 {
				t.Fatalf("expected 1 processed delivery, got %d", processed)
			}
			deliveries, err := store.ListAlertDeliveries(ctx, control.AlertDeliveryQuery{Scope: tenancy.All()})
			if err != nil {
				t.Fatalf("list deliveries: %v", err)
			}
			delivery := alertDeliveryForRule(t, deliveries, rule.ID)
			if delivery.Status != "failed" || delivery.Attempts != 1 {
				t.Fatalf("expected immediate permanent failure for %s, got %#v", tc.target, delivery)
			}
			if !strings.Contains(delivery.LastError, "blocked") {
				t.Fatalf("expected SSRF blocked error message for %s, got %q", tc.target, delivery.LastError)
			}
		})
	}
	if hits.Load() != 0 {
		t.Fatalf("expected loopback server to receive 0 requests, got %d", hits.Load())
	}
}

func TestAlertDeliveryWorkerBlocksDNSResolutionToPrivateIP(t *testing.T) {
	store := postgrestest.Open(t, nil)
	ctx := context.Background()
	rule, err := store.CreateAlertRule(postgrestest.AdminContext(t, store, ctx), control.AlertRule{
		Name:      "DNS rebind rule",
		Enabled:   true,
		EventType: "attack",
		Severity:  "high",
		Condition: "severity == high",
		Target:    "https://hooks.internal.example/notify",
	})
	if err != nil {
		t.Fatalf("create alert rule: %v", err)
	}
	if _, err := store.IngestEvent(agentContext(t, store, ctx), control.SecurityEvent{
		Type:          "attack",
		ApplicationID: "app_default",
		EnvironmentID: "env_default",
		AgentID:       "agt_live",
		Severity:      "high",
		Message:       "dns rebind ssrf test",
	}); err != nil {
		t.Fatalf("ingest event: %v", err)
	}

	worker := newTestWorker(t, store, Options{})
	worker.lookupIPAddr = func(_ context.Context, _ string) ([]net.IPAddr, error) {
		return []net.IPAddr{
			{IP: net.ParseIP("93.184.216.34")},
			{IP: net.ParseIP("169.254.169.254")},
		}, nil
	}
	processed, err := worker.ProcessOnce(ctx)
	if err != nil || processed != 1 {
		t.Fatalf("process once: processed=%d err=%v", processed, err)
	}
	deliveries, err := store.ListAlertDeliveries(ctx, control.AlertDeliveryQuery{Scope: tenancy.All()})
	if err != nil {
		t.Fatalf("list deliveries: %v", err)
	}
	delivery := alertDeliveryForRule(t, deliveries, rule.ID)
	if delivery.Status != "failed" || delivery.Attempts != 1 || delivery.LastError != "the https target hooks.internal.example is at a blocked address" {
		t.Fatalf("expected immediate permanent DNS SSRF failure, got %#v", delivery)
	}

	if isBlockedWebhookIP(netip.MustParseAddr("93.184.216.34")) {
		t.Fatal("expected public IP 93.184.216.34 to be allowed")
	}
	if !isBlockedWebhookIP(netip.MustParseAddr("::ffff:127.0.0.1")) {
		t.Fatal("expected IPv4-mapped IPv6 loopback to be blocked")
	}
}

func TestAlertDeliveryWorkerBlocksRedirects(t *testing.T) {
	store := postgrestest.Open(t, nil)
	var targetHits atomic.Int32
	redirectServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/final" {
			targetHits.Add(1)
			w.WriteHeader(http.StatusOK)
			return
		}
		http.Redirect(w, r, "/final", http.StatusFound)
	}))
	defer redirectServer.Close()

	ctx := context.Background()
	rule, err := store.CreateAlertRule(postgrestest.AdminContext(t, store, ctx), control.AlertRule{
		Name:      "Redirect webhook",
		Enabled:   true,
		EventType: "attack",
		Severity:  "high",
		Condition: "severity == high",
		Target:    redirectServer.URL + "/start",
	})
	if err != nil {
		t.Fatalf("create alert rule: %v", err)
	}
	if _, err := store.IngestEvent(agentContext(t, store, ctx), control.SecurityEvent{
		Type:          "attack",
		ApplicationID: "app_default",
		EnvironmentID: "env_default",
		AgentID:       "agt_live",
		Severity:      "high",
		Message:       "redirect test",
	}); err != nil {
		t.Fatalf("ingest event: %v", err)
	}

	worker := newTestWorker(t, store, Options{
		AllowPrivateTargets: true,
	})
	processed, err := worker.ProcessOnce(ctx)
	if err != nil || processed != 1 {
		t.Fatalf("process once: processed=%d err=%v", processed, err)
	}
	if targetHits.Load() != 0 {
		t.Fatalf("expected redirect target to receive 0 hits, got %d", targetHits.Load())
	}
	deliveries, err := store.ListAlertDeliveries(ctx, control.AlertDeliveryQuery{Scope: tenancy.All()})
	if err != nil {
		t.Fatalf("list deliveries: %v", err)
	}
	delivery := alertDeliveryForRule(t, deliveries, rule.ID)
	if delivery.Status != "failed" || delivery.Attempts != 1 || !strings.Contains(delivery.LastError, "redirect") {
		t.Fatalf("expected immediate permanent redirect failure, got %#v", delivery)
	}
}

func TestAlertDeliveryWorkerExponentialBackoffAndPermanentFailure(t *testing.T) {
	var mu sync.Mutex
	store, db := postgrestest.OpenDB(t, nil)
	elapse := elapser(t, db)

	var transientCalls atomic.Int32
	sentIDs := map[string][]string{}
	flakyServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload map[string]any
		_ = json.NewDecoder(r.Body).Decode(&payload)
		id, _ := payload["id"].(string)
		mu.Lock()
		sentIDs[r.URL.Path] = append(sentIDs[r.URL.Path], id)
		mu.Unlock()
		if r.URL.Path == "/bad-request" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		transientCalls.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer flakyServer.Close()

	ctx := context.Background()
	transientRule, err := store.CreateAlertRule(postgrestest.AdminContext(t, store, ctx), control.AlertRule{
		Name:      "Transient 503 webhook",
		Enabled:   true,
		EventType: "attack",
		Severity:  "high",
		Condition: "severity == high",
		Target:    flakyServer.URL + "/flaky",
	})
	if err != nil {
		t.Fatalf("create transient alert rule: %v", err)
	}
	permanentRule, err := store.CreateAlertRule(postgrestest.AdminContext(t, store, ctx), control.AlertRule{
		Name:      "Permanent 400 webhook",
		Enabled:   true,
		EventType: "attack",
		Severity:  "high",
		Condition: "severity == high",
		Target:    flakyServer.URL + "/bad-request",
	})
	if err != nil {
		t.Fatalf("create permanent alert rule: %v", err)
	}
	if _, err := store.IngestEvent(agentContext(t, store, ctx), control.SecurityEvent{
		Type:          "attack",
		ApplicationID: "app_default",
		EnvironmentID: "env_default",
		AgentID:       "agt_live",
		Severity:      "high",
		Message:       "backoff test",
	}); err != nil {
		t.Fatalf("ingest event: %v", err)
	}

	worker := newTestWorker(t, store, Options{
		AllowPrivateTargets: true,
		MaxAttempts:         5,
		RetryBaseDelay:      10 * time.Second,
		MaxRetryDelay:       5 * time.Minute,
	})

	// Attempt 1: 400 fails immediately; 503 requeues with +10s backoff.
	processed, err := worker.ProcessOnce(ctx)
	if err != nil || processed != 2 {
		t.Fatalf("attempt 1: processed=%d err=%v", processed, err)
	}
	deliveries, err := store.ListAlertDeliveries(ctx, control.AlertDeliveryQuery{Scope: tenancy.All()})
	if err != nil {
		t.Fatalf("list deliveries: %v", err)
	}
	perm := alertDeliveryForRule(t, deliveries, permanentRule.ID)
	if perm.Status != "failed" || perm.Attempts != 1 {
		t.Fatalf("expected 400 to fail immediately on attempt 1, got %#v", perm)
	}

	expectedDelays := []time.Duration{10 * time.Second, 20 * time.Second, 40 * time.Second, 80 * time.Second}
	for i, delay := range expectedDelays {
		deliveries, err = store.ListAlertDeliveries(ctx, control.AlertDeliveryQuery{Scope: tenancy.All()})
		if err != nil {
			t.Fatalf("list deliveries: %v", err)
		}
		tr := alertDeliveryForRule(t, deliveries, transientRule.ID)
		if tr.Status != "queued" || tr.Attempts != i+1 {
			t.Fatalf("attempt %d: expected queued for a retry, got %#v", i+1, tr)
		}
		// The retry is due its delay after the failed attempt: a second
		// short of it, the worker must NOT claim or retry the delivery.
		elapse(delay - time.Second)
		if p, err := worker.ProcessOnce(ctx); err != nil || p != 0 {
			t.Fatalf("attempt %d before backoff: expected 0 processed, got %d (err=%v)", i+1, p, err)
		}
		// Advance to next_attempt_at so the next attempt runs.
		elapse(time.Second)
		if p, err := worker.ProcessOnce(ctx); err != nil || p != 1 {
			t.Fatalf("attempt %d after backoff: expected 1 processed, got %d (err=%v)", i+2, p, err)
		}
	}

	// After 5 total attempts, transient delivery must transition to permanent failed.
	deliveries, err = store.ListAlertDeliveries(ctx, control.AlertDeliveryQuery{Scope: tenancy.All()})
	if err != nil {
		t.Fatalf("list deliveries: %v", err)
	}
	tr := alertDeliveryForRule(t, deliveries, transientRule.ID)
	if tr.Status != "failed" || tr.Attempts != 5 {
		t.Fatalf("expected failed after 5 attempts, got %#v", tr)
	}
	if transientCalls.Load() != 5 {
		t.Fatalf("expected 5 total HTTP attempts for 503 target, got %d", transientCalls.Load())
	}
	mu.Lock()
	defer mu.Unlock()
	if want := slices.Repeat([]string{tr.ID}, 5); !slices.Equal(sentIDs["/flaky"], want) {
		t.Fatalf("every attempt names the stored delivery %s: %v", tr.ID, sentIDs["/flaky"])
	}
	if want := []string{perm.ID}; !slices.Equal(sentIDs["/bad-request"], want) {
		t.Fatalf("the permanent failure names the stored delivery %s: %v", perm.ID, sentIDs["/bad-request"])
	}
}

// elapser returns elapse, which lets d pass for the leases and retry delays
// the store keeps on the database's clock.
func elapser(t *testing.T, db *sql.DB) func(d time.Duration) {
	t.Helper()
	return func(d time.Duration) {
		t.Helper()
		if _, err := db.ExecContext(context.Background(), `
			UPDATE alert_deliveries
			SET lease_until = lease_until - $1::bigint * interval '1 microsecond',
				next_attempt_at = next_attempt_at - $1::bigint * interval '1 microsecond'
		`, d.Microseconds()); err != nil {
			t.Fatalf("let %s pass: %v", d, err)
		}
	}
}

// newTestWorker is a worker with options a test means to be valid.
// agentContext is ctx as the edge hands it to the store for a request of an
// agent of the default application.
func agentContext(t *testing.T, store control.Store, ctx context.Context) context.Context {
	t.Helper()
	credential, err := store.AuthorizeAgent(ctx, "app_default", postgrestest.ApplicationSecret, "", "")
	if err != nil {
		t.Fatalf("authorize an agent of the default application: %v", err)
	}
	return control.WithAgentCredential(ctx, credential)
}

func newTestWorker(t *testing.T, store control.Store, opts Options) *Worker {
	t.Helper()
	worker, err := NewWorker(store, discardLogger(), opts)
	if err != nil {
		t.Fatal(err)
	}
	return worker
}

func alertDeliveryForRule(t *testing.T, deliveries []control.AlertDelivery, ruleID string) control.AlertDelivery {
	t.Helper()
	for _, delivery := range deliveries {
		if delivery.AlertRuleID == ruleID {
			return delivery
		}
	}
	t.Fatalf("missing alert delivery for rule %s in %#v", ruleID, deliveries)
	return control.AlertDelivery{}
}

func TestAlertDeliveryWorkerConcurrentTwoWorkersNoDuplicates(t *testing.T) {
	store := postgrestest.Open(t, nil)
	var deliveredCount atomic.Int32
	inFlight := make(chan struct{}, 2)
	release := make(chan struct{})
	webhook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		deliveredCount.Add(1)
		inFlight <- struct{}{}
		<-release
		w.WriteHeader(http.StatusAccepted)
	}))
	defer webhook.Close()

	ctx := context.Background()
	rule, err := store.CreateAlertRule(postgrestest.AdminContext(t, store, ctx), control.AlertRule{
		Name:      "Concurrent webhook",
		Enabled:   true,
		EventType: "attack",
		Severity:  "high",
		Condition: "severity == high",
		Target:    webhook.URL,
	})
	if err != nil {
		t.Fatalf("create alert rule: %v", err)
	}
	if _, err := store.IngestEvent(agentContext(t, store, ctx), control.SecurityEvent{
		Type:          "attack",
		ApplicationID: "app_default",
		EnvironmentID: "env_default",
		AgentID:       "agt_live",
		Severity:      "high",
		Message:       "concurrent delivery test",
	}); err != nil {
		t.Fatalf("ingest event: %v", err)
	}

	workerA := newTestWorker(t, store, Options{WorkerID: "worker-a", AllowPrivateTargets: true})
	workerB := newTestWorker(t, store, Options{WorkerID: "worker-b", AllowPrivateTargets: true})

	var wg sync.WaitGroup
	var processedA, processedB int
	var errA, errB error
	wg.Add(1)
	go func() {
		defer wg.Done()
		processedA, errA = workerA.ProcessOnce(ctx)
	}()

	<-inFlight
	processedB, errB = workerB.ProcessOnce(ctx)
	close(release)
	wg.Wait()

	if errA != nil || errB != nil {
		t.Fatalf("unexpected worker errors: errA=%v errB=%v", errA, errB)
	}
	if processedA != 1 || processedB != 0 {
		t.Fatalf("expected workerA=1 workerB=0, got workerA=%d workerB=%d", processedA, processedB)
	}
	if got := deliveredCount.Load(); got != 1 {
		t.Fatalf("expected exactly one webhook POST across two workers, got %d", got)
	}
	deliveries, err := store.ListAlertDeliveries(ctx, control.AlertDeliveryQuery{Scope: tenancy.All()})
	if err != nil {
		t.Fatalf("list alert deliveries: %v", err)
	}
	delivery := alertDeliveryForRule(t, deliveries, rule.ID)
	if delivery.Status != "delivered" || delivery.Attempts != 1 {
		t.Fatalf("expected delivered once, got %#v", delivery)
	}
}

func TestAlertDeliveryWorkerReclaimsExpiredLease(t *testing.T) {
	var mu sync.Mutex
	store, db := postgrestest.OpenDB(t, nil)
	elapse := elapser(t, db)
	var calls atomic.Int32
	var sentIDs []string
	firstStarted := make(chan struct{})
	unblockFirst := make(chan struct{})
	webhook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload map[string]any
		_ = json.NewDecoder(r.Body).Decode(&payload)
		id, _ := payload["id"].(string)
		mu.Lock()
		sentIDs = append(sentIDs, id)
		mu.Unlock()
		if calls.Add(1) == 1 {
			close(firstStarted)
			<-unblockFirst
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer webhook.Close()

	ctx := context.Background()
	rule, err := store.CreateAlertRule(postgrestest.AdminContext(t, store, ctx), control.AlertRule{
		Name:      "Lease expiry webhook",
		Enabled:   true,
		EventType: "attack",
		Severity:  "high",
		Condition: "severity == high",
		Target:    webhook.URL,
	})
	if err != nil {
		t.Fatalf("create alert rule: %v", err)
	}
	if _, err := store.IngestEvent(agentContext(t, store, ctx), control.SecurityEvent{
		Type:          "attack",
		ApplicationID: "app_default",
		EnvironmentID: "env_default",
		AgentID:       "agt_live",
		Severity:      "high",
		Message:       "lease expiry test",
	}); err != nil {
		t.Fatalf("ingest event: %v", err)
	}

	workerA := newTestWorker(t, store, Options{WorkerID: "worker-a", AllowPrivateTargets: true})
	workerB := newTestWorker(t, store, Options{WorkerID: "worker-b", AllowPrivateTargets: true})

	var wg sync.WaitGroup
	var processedA int
	var errA error
	wg.Add(1)
	go func() {
		defer wg.Done()
		processedA, errA = workerA.ProcessOnce(ctx)
	}()

	<-firstStarted
	elapse(time.Minute)
	processedB, errB := workerB.ProcessOnce(ctx)
	if errB != nil || processedB != 1 {
		t.Fatalf("expected worker B to take the delivery over and process it, got processed=%d err=%v", processedB, errB)
	}

	close(unblockFirst)
	wg.Wait()
	if errA != nil {
		t.Fatalf("expected stale worker A to ignore ErrLeaseLost cleanly, got %v", errA)
	}
	if processedA != 0 {
		t.Fatalf("expected stale worker A to report 0 completed deliveries, got %d", processedA)
	}

	deliveries, err := store.ListAlertDeliveries(ctx, control.AlertDeliveryQuery{Scope: tenancy.All()})
	if err != nil {
		t.Fatalf("list alert deliveries: %v", err)
	}
	delivery := alertDeliveryForRule(t, deliveries, rule.ID)
	if delivery.Status != "delivered" || delivery.Attempts != 2 || delivery.LastError != "" {
		t.Fatalf("expected worker B's delivered status preserved, its takeover the second attempt, got %#v", delivery)
	}
	mu.Lock()
	defer mu.Unlock()
	if want := []string{delivery.ID, delivery.ID}; !slices.Equal(sentIDs, want) {
		t.Fatalf("the stale send and the reclaimed one both name the stored delivery %s: %v", delivery.ID, sentIDs)
	}
}

// A worker's dispatch is answered late. The store's lease starts no earlier
// than the worker's call, so the worker counts its hold from the call: it
// starts the request only if its whole timeout, and a margin to record the
// outcome, still fit. Answered in time it sends; answered a margin late it
// sends nothing and the delivery is sent once its lease runs out; answered
// after another worker took the delivery over, it sends nothing either. The
// delivery is sent exactly once each time.
func TestAlertDeliveryWorkerSendsNothingItsHoldCannotCover(t *testing.T) {
	const requestTimeout, margin = time.Second, 200 * time.Millisecond
	const lease = requestTimeout + 2*margin
	for name, tc := range map[string]struct {
		late     time.Duration
		takeover bool
		sends    bool
	}{
		"answered in time":          {0, false, true},
		"answered a margin late":    {margin + 100*time.Millisecond, false, false},
		"answered after a takeover": {lease + 100*time.Millisecond, true, false},
	} {
		t.Run(name, func(t *testing.T) {
			store, db := postgrestest.OpenDB(t, nil)
			elapse := elapser(t, db)
			var mu sync.Mutex
			var sent []string
			webhook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var payload map[string]any
				_ = json.NewDecoder(r.Body).Decode(&payload)
				mu.Lock()
				sent = append(sent, payload["id"].(string))
				mu.Unlock()
				w.WriteHeader(http.StatusAccepted)
			}))
			defer webhook.Close()
			ctx := context.Background()
			rule, err := store.CreateAlertRule(postgrestest.AdminContext(t, store, ctx), control.AlertRule{Name: "Late", Enabled: true, EventType: "attack", Severity: "high", Target: webhook.URL})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := store.IngestEvent(agentContext(t, store, ctx), control.SecurityEvent{Type: "attack", ApplicationID: "app_default", EnvironmentID: "env", AgentID: "agt", Severity: "high", Message: "m"}); err != nil {
				t.Fatal(err)
			}
			worker := func(id string, store control.Store) *Worker {
				w := newTestWorker(t, store, Options{WorkerID: id, RequestTimeout: requestTimeout, AllowPrivateTargets: true})
				w.margin = margin
				return w
			}
			late := &lateDispatch{Store: store, then: func() {
				time.Sleep(tc.late)
				elapse(tc.late)
				if tc.takeover {
					if n, err := worker("worker-b", store).ProcessOnce(ctx); err != nil || n != 1 {
						t.Errorf("worker-b takes the delivery over and sends it: %d %v", n, err)
					}
				}
			}}

			processed, err := worker("worker-a", late).ProcessOnce(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if late.lease != lease {
				t.Errorf("the worker holds the delivery for one request and two margins, %s, got %s", lease, late.lease)
			}
			if (processed == 1) != tc.sends {
				t.Fatalf("worker-a sends: %v, processed %d", tc.sends, processed)
			}
			if !tc.sends && !tc.takeover {
				elapse(time.Minute)
				if n, err := worker("worker-b", store).ProcessOnce(ctx); err != nil || n != 1 {
					t.Fatalf("once the lease runs out the delivery is sent: %d %v", n, err)
				}
			}
			deliveries, err := store.ListAlertDeliveries(ctx, control.AlertDeliveryQuery{Scope: tenancy.All()})
			if err != nil {
				t.Fatal(err)
			}
			delivery := alertDeliveryForRule(t, deliveries, rule.ID)
			wantAttempts := 1
			if !tc.sends {
				wantAttempts = 2
			}
			mu.Lock()
			defer mu.Unlock()
			if !slices.Equal(sent, []string{delivery.ID}) || delivery.Status != "delivered" || delivery.Attempts != wantAttempts {
				t.Fatalf("the delivery is sent once and recorded after %d attempts: sent %v, %#v", wantAttempts, sent, delivery)
			}
		})
	}
}

// lateDispatch is a store whose dispatch that found a delivery answers the
// worker only once then has run, and which records the lease asked for.
type lateDispatch struct {
	control.Store
	then  func()
	lease time.Duration
}

func (s *lateDispatch) DispatchAlertDelivery(ctx context.Context, dispatch control.AlertDispatch) (control.AlertDelivery, bool, error) {
	s.lease = dispatch.Lease
	delivery, found, err := s.Store.DispatchAlertDelivery(ctx, dispatch)
	if found {
		s.then()
	}
	return delivery, found, err
}

// A worker told to stop while a target is still answering finishes that send
// and records it before Run returns, and dispatches nothing more.
func TestAlertDeliveryWorkerFinishesTheSendInFlightWhenStopped(t *testing.T) {
	store := postgrestest.Open(t, nil)
	reached, release := make(chan struct{}, 2), make(chan struct{})
	webhook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reached <- struct{}{}
		<-release
		w.WriteHeader(http.StatusAccepted)
	}))
	defer webhook.Close()
	ctx := context.Background()
	if _, err := store.CreateAlertRule(postgrestest.AdminContext(t, store, ctx), control.AlertRule{Name: "Stopped", Enabled: true, EventType: "attack", Severity: "high", Target: webhook.URL}); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := store.IngestEvent(agentContext(t, store, ctx), control.SecurityEvent{Type: "attack", ApplicationID: "app_default", EnvironmentID: "env_default", AgentID: "agt_live", Severity: "high", Message: "m"}); err != nil {
			t.Fatal(err)
		}
	}
	running, stop := context.WithCancel(ctx)
	defer stop()
	stopped := make(chan struct{})
	worker := newTestWorker(t, store, Options{AllowPrivateTargets: true})
	go func() {
		worker.Run(running)
		close(stopped)
	}()
	<-reached
	stop()
	select {
	case <-stopped:
		t.Error("the worker returned while its send was in flight")
	case <-time.After(200 * time.Millisecond):
	}
	close(release)
	<-stopped
	deliveries, err := store.ListAlertDeliveries(ctx, control.AlertDeliveryQuery{Scope: tenancy.All()})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, delivery := range deliveries {
		got = append(got, fmt.Sprintf("%s after %d", delivery.Status, delivery.Attempts))
	}
	slices.Sort(got)
	if want := []string{"delivered after 1", "queued after 0"}; !slices.Equal(got, want) {
		t.Fatalf("the send in flight is recorded and the other delivery left queued: %q, want %q", got, want)
	}
}

func TestAlertDeliveryWorkerBlocksMalformed3xxLocationImmediately(t *testing.T) {
	store := postgrestest.Open(t, nil)
	var hits atomic.Int32
	malformedRedirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.Header().Set("Location", "http://[::1")
		w.WriteHeader(http.StatusFound)
	}))
	defer malformedRedirect.Close()

	ctx := context.Background()
	rule, err := store.CreateAlertRule(postgrestest.AdminContext(t, store, ctx), control.AlertRule{
		Name:      "Malformed redirect rule",
		Enabled:   true,
		EventType: "attack",
		Severity:  "high",
		Condition: "severity == high",
		Target:    malformedRedirect.URL,
	})
	if err != nil {
		t.Fatalf("create alert rule: %v", err)
	}
	if _, err := store.IngestEvent(agentContext(t, store, ctx), control.SecurityEvent{
		Type:          "attack",
		ApplicationID: "app_default",
		EnvironmentID: "env_default",
		AgentID:       "agt_live",
		Severity:      "high",
		Message:       "malformed 302 test",
	}); err != nil {
		t.Fatalf("ingest event: %v", err)
	}

	worker := newTestWorker(t, store, Options{
		AllowPrivateTargets: true,
		MaxAttempts:         5,
	})
	processed, err := worker.ProcessOnce(ctx)
	if err != nil || processed != 1 {
		t.Fatalf("process once: processed=%d err=%v", processed, err)
	}
	deliveries, err := store.ListAlertDeliveries(ctx, control.AlertDeliveryQuery{Scope: tenancy.All()})
	if err != nil {
		t.Fatalf("list deliveries: %v", err)
	}
	delivery := alertDeliveryForRule(t, deliveries, rule.ID)
	if delivery.Status != "failed" || delivery.Attempts != 1 || !strings.Contains(delivery.LastError, "redirect") {
		t.Fatalf("expected malformed 3xx Location to fail permanently on attempt 1 without retry, got %#v", delivery)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected exactly 1 HTTP attempt, got %d", hits.Load())
	}
}

// The worker records why a send failed by what went wrong, naming the target
// by scheme and host: nothing of a URL's path, query or user information,
// where webhook credentials live, reaches the error, nor the address a host
// resolved to inside the network, nor a scheme that is not http or https.
func TestDeliveryErrorsNameTheTargetByOriginOnly(t *testing.T) {
	failing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) }))
	defer failing.Close()
	redirecting := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://elsewhere.example.test/SECRET", http.StatusFound)
	}))
	defer redirecting.Close()
	release := make(chan struct{})
	stalling := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	defer stalling.Close()
	defer close(release)
	refusing := httptest.NewServer(nil)
	refusingHost := strings.TrimPrefix(refusing.URL, "http://")
	refusing.Close()
	host := func(server *httptest.Server) string { return strings.TrimPrefix(server.URL, "http://") }
	const secret = "/services/SECRET?token=SECRET#SECRET"
	withSecret := func(base string) string {
		return strings.Replace(base, "http://", "http://user:SECRET@", 1) + secret
	}

	open := newTestWorker(t, nil, Options{AllowPrivateTargets: true, RequestTimeout: 200 * time.Millisecond})
	guarded := newTestWorker(t, nil, Options{})
	guarded.lookupIPAddr = func(_ context.Context, name string) ([]net.IPAddr, error) {
		if name == "metadata.example.test" {
			return []net.IPAddr{{IP: net.ParseIP("169.254.169.254")}}, nil
		}
		return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
	}
	for _, tc := range []struct {
		worker    *Worker
		target    string
		status    string
		lastError string
	}{
		{open, withSecret(failing.URL), "queued", "the http target " + host(failing) + " answered HTTP 502"},
		{open, withSecret(redirecting.URL), "failed", "the http target " + host(redirecting) + " answered with a redirect (HTTP 302), which is not followed"},
		{open, withSecret(stalling.URL), "queued", "the http target " + host(stalling) + " did not answer in time"},
		{open, withSecret("http://" + refusingHost), "queued", "the http target " + refusingHost + " refused the connection"},
		{guarded, "https://user:SECRET@nowhere.example.test" + secret, "queued", "the https target nowhere.example.test could not be resolved"},
		{guarded, "https://metadata.example.test:8443" + secret, "failed", "the https target metadata.example.test:8443 is at a blocked address"},
		{guarded, "http://127.0.0.1:1" + secret, "failed", "the http target 127.0.0.1:1 is at a blocked address"},
		{guarded, "ftp://user:SECRET@hooks.example.test" + secret, "failed", "alert target must be an http or https webhook URL"},
		{guarded, "SECRET:hooks.example.test" + secret, "failed", "alert target must be an http or https webhook URL"},
	} {
		status, lastError, _ := tc.worker.deliver(t.Context(), control.AlertDelivery{ID: "adl_1", Target: tc.target})
		if status != tc.status || lastError != tc.lastError {
			t.Errorf("%s:\n got %s %q\nwant %s %q", tc.target, status, lastError, tc.status, tc.lastError)
		}
	}
}

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}
