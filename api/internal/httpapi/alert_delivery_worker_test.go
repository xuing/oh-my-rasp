package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
)

func TestAlertDeliveryWorkerDeliversWebhookTargets(t *testing.T) {
	now := func() time.Time { return time.Date(2026, 6, 2, 9, 0, 0, 0, time.UTC) }
	store := control.NewMemoryStoreWithSeed(now, control.MemorySeed{
		AdminEmail:        "admin@ohmyrasp.local",
		AdminPassword:     "change-me",
		ApplicationSecret: "app-secret",
		EnvironmentName:   "production",
		EnvironmentKind:   "production",
	})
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
	rule, err := store.CreateAlertRule(ctx, "usr_admin", control.AlertRule{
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
	event, err := store.IngestEvent(ctx, control.SecurityEvent{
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

	worker := NewAlertDeliveryWorker(store, slog.New(slog.NewTextHandler(bytes.NewBuffer(nil), nil)), AlertDeliveryWorkerOptions{})
	worker.now = func() time.Time { return now().Add(time.Minute) }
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
	deliveries, err := store.ListAlertDeliveries(ctx)
	if err != nil {
		t.Fatalf("list alert deliveries: %v", err)
	}
	delivery := alertDeliveryForRule(t, deliveries, rule.ID)
	if delivery.Status != "delivered" || delivery.Attempts != 1 || delivery.DeliveredAt == nil || delivery.LastError != "" {
		t.Fatalf("expected delivered webhook delivery, got %#v", delivery)
	}
}

func TestAlertDeliveryWorkerFailsUnsupportedTargets(t *testing.T) {
	now := func() time.Time { return time.Date(2026, 6, 2, 9, 0, 0, 0, time.UTC) }
	store := control.NewMemoryStoreWithSeed(now, control.MemorySeed{
		AdminEmail:        "admin@ohmyrasp.local",
		AdminPassword:     "change-me",
		ApplicationSecret: "app-secret",
		EnvironmentName:   "production",
		EnvironmentKind:   "production",
	})
	ctx := context.Background()
	rule, err := store.CreateAlertRule(ctx, "usr_admin", control.AlertRule{
		Name:      "Unsupported target",
		Enabled:   true,
		EventType: "attack",
		Severity:  "medium",
		Condition: "severity == medium",
		Target:    "webhook://security-operations",
	})
	if err != nil {
		t.Fatalf("create alert rule: %v", err)
	}
	if _, err := store.IngestEvent(ctx, control.SecurityEvent{
		Type:          "attack",
		ApplicationID: "app_default",
		EnvironmentID: "env_default",
		AgentID:       "agt_live",
		Severity:      "medium",
		Message:       "monitored request",
	}); err != nil {
		t.Fatalf("ingest event: %v", err)
	}

	worker := NewAlertDeliveryWorker(store, slog.New(slog.NewTextHandler(bytes.NewBuffer(nil), nil)), AlertDeliveryWorkerOptions{})
	processed, err := worker.ProcessOnce(ctx)
	if err != nil {
		t.Fatalf("process alert deliveries: %v", err)
	}
	if processed != 1 {
		t.Fatalf("expected one processed delivery, got %d", processed)
	}
	deliveries, err := store.ListAlertDeliveries(ctx)
	if err != nil {
		t.Fatalf("list alert deliveries: %v", err)
	}
	delivery := alertDeliveryForRule(t, deliveries, rule.ID)
	if delivery.Status != "failed" || delivery.Attempts != 1 || delivery.LastError == "" || delivery.DeliveredAt != nil {
		t.Fatalf("expected failed unsupported delivery, got %#v", delivery)
	}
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
	now := func() time.Time { return time.Date(2026, 6, 2, 9, 0, 0, 0, time.UTC) }
	store := control.NewMemoryStoreWithSeed(now, control.MemorySeed{
		AdminEmail:        "admin@ohmyrasp.local",
		AdminPassword:     "change-me",
		ApplicationSecret: "app-secret",
		EnvironmentName:   "production",
		EnvironmentKind:   "production",
	})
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
	rule, err := store.CreateAlertRule(ctx, "usr_admin", control.AlertRule{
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
	if _, err := store.IngestEvent(ctx, control.SecurityEvent{
		Type:          "attack",
		ApplicationID: "app_default",
		EnvironmentID: "env_default",
		AgentID:       "agt_live",
		Severity:      "high",
		Message:       "concurrent delivery test",
	}); err != nil {
		t.Fatalf("ingest event: %v", err)
	}

	workerA := NewAlertDeliveryWorker(store, discardLogger(), AlertDeliveryWorkerOptions{
		WorkerID: "worker-a",
		LeaseTTL: 30 * time.Second,
	})
	workerB := NewAlertDeliveryWorker(store, discardLogger(), AlertDeliveryWorkerOptions{
		WorkerID: "worker-b",
		LeaseTTL: 30 * time.Second,
	})

	var wg sync.WaitGroup
	var processedA, processedB int
	var errA, errB error
	wg.Add(1)
	go func() {
		defer wg.Done()
		processedA, errA = workerA.ProcessOnce(ctx)
	}()

	// Wait until worker A holds the lease and is performing HTTP I/O outside TX 1.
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
	deliveries, err := store.ListAlertDeliveries(ctx)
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
	currentTime := time.Date(2026, 6, 2, 9, 0, 0, 0, time.UTC)
	now := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return currentTime
	}
	advance := func(d time.Duration) {
		mu.Lock()
		currentTime = currentTime.Add(d)
		mu.Unlock()
	}

	store := control.NewMemoryStoreWithSeed(now, control.MemorySeed{
		AdminEmail:        "admin@ohmyrasp.local",
		AdminPassword:     "change-me",
		ApplicationSecret: "app-secret",
		EnvironmentName:   "production",
		EnvironmentKind:   "production",
	})
	var calls atomic.Int32
	firstStarted := make(chan struct{})
	unblockFirst := make(chan struct{})
	webhook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if calls.Add(1) == 1 {
			close(firstStarted)
			<-unblockFirst
			// Simulate stale worker returning 500 after losing its lease; it must not clobber worker B.
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer webhook.Close()

	ctx := context.Background()
	rule, err := store.CreateAlertRule(ctx, "usr_admin", control.AlertRule{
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
	if _, err := store.IngestEvent(ctx, control.SecurityEvent{
		Type:          "attack",
		ApplicationID: "app_default",
		EnvironmentID: "env_default",
		AgentID:       "agt_live",
		Severity:      "high",
		Message:       "lease expiry test",
	}); err != nil {
		t.Fatalf("ingest event: %v", err)
	}

	workerA := NewAlertDeliveryWorker(store, discardLogger(), AlertDeliveryWorkerOptions{
		WorkerID: "worker-a",
		LeaseTTL: 10 * time.Second,
	})
	workerA.now = now
	workerB := NewAlertDeliveryWorker(store, discardLogger(), AlertDeliveryWorkerOptions{
		WorkerID: "worker-b",
		LeaseTTL: 10 * time.Second,
	})
	workerB.now = now

	var wg sync.WaitGroup
	var processedA int
	var errA error
	wg.Add(1)
	go func() {
		defer wg.Done()
		processedA, errA = workerA.ProcessOnce(ctx)
	}()

	<-firstStarted
	// Advance clock past worker A's lease TTL so worker B can reclaim and deliver.
	advance(15 * time.Second)
	processedB, errB := workerB.ProcessOnce(ctx)
	if errB != nil || processedB != 1 {
		t.Fatalf("expected worker B to reclaim and process 1 delivery, got processed=%d err=%v", processedB, errB)
	}

	// Unblock stale worker A; its TX 2 must observe ErrLeaseLost and leave worker B's delivery intact.
	close(unblockFirst)
	wg.Wait()
	if errA != nil {
		t.Fatalf("expected stale worker A to ignore ErrLeaseLost cleanly, got %v", errA)
	}
	if processedA != 0 {
		t.Fatalf("expected stale worker A to report 0 completed deliveries, got %d", processedA)
	}

	deliveries, err := store.ListAlertDeliveries(ctx)
	if err != nil {
		t.Fatalf("list alert deliveries: %v", err)
	}
	delivery := alertDeliveryForRule(t, deliveries, rule.ID)
	if delivery.Status != "delivered" || delivery.Attempts != 1 || delivery.LastError != "" {
		t.Fatalf("expected worker B's delivered status preserved, got %#v", delivery)
	}
}
