package httpapi

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/tenancy"
)

type spyMetricsStore struct {
	*control.MemoryStore
	listEventsCalls     atomic.Int32
	eventFreshnessCalls atomic.Int32
	statusGroupCalls    atomic.Int32
	delay               time.Duration
}

func (s *spyMetricsStore) AgentStatusGroups(ctx context.Context, scope tenancy.Scope) ([]control.AgentStatusGroup, error) {
	s.statusGroupCalls.Add(1)
	if s.delay > 0 {
		time.Sleep(s.delay)
	}
	return s.MemoryStore.AgentStatusGroups(ctx, scope)
}

// ListAgents is never what a scrape reads: it materializes every agent.
func (s *spyMetricsStore) ListAgents(context.Context, control.AgentQuery) (control.AgentPage, error) {
	panic("a metrics scrape must not list agents")
}

func (s *spyMetricsStore) ListEvents(ctx context.Context, filter control.EventFilter, after *control.EventCursor, limit int) (control.EventPage, error) {
	s.listEventsCalls.Add(1)
	return s.MemoryStore.ListEvents(ctx, filter, after, limit)
}

func (s *spyMetricsStore) EventFreshness(ctx context.Context) (map[string]time.Time, error) {
	s.eventFreshnessCalls.Add(1)
	return s.MemoryStore.EventFreshness(ctx)
}

func TestMetricsLowCardinalityLabelsAndFreshnessQuery(t *testing.T) {
	now := time.Date(2026, 6, 2, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	mem := testMemoryStore(clock)
	spy := &spyMetricsStore{MemoryStore: mem}
	ctx := context.Background()

	// Register two agents in the same app/env with different hostnames and versions.
	if _, err := mem.RegisterAgent(ctx, "app_default", "dev-app-secret", control.Agent{
		EnvironmentID: "env_default",
		Hostname:      "host-alpha.internal",
		Runtime:       "java",
		Version:       "1.0.1",
	}); err != nil {
		t.Fatalf("register agent 1: %v", err)
	}
	if _, err := mem.RegisterAgent(ctx, "app_default", "dev-app-secret", control.Agent{
		EnvironmentID: "env_default",
		Hostname:      "host-beta.internal",
		Runtime:       "java",
		Version:       "1.0.2",
	}); err != nil {
		t.Fatalf("register agent 2: %v", err)
	}
	if _, err := mem.IngestEvent(ctx, control.SecurityEvent{
		Type:          "attack",
		ApplicationID: "app_default",
		EnvironmentID: "env_default",
		AgentID:       "agt_1",
		Severity:      "high",
		Message:       "blocked",
		OccurredAt:    now.Add(-30 * time.Second),
	}); err != nil {
		t.Fatalf("ingest attack event: %v", err)
	}
	if _, err := mem.IngestEvent(ctx, control.SecurityEvent{
		Type:          "performance",
		ApplicationID: "app_default",
		EnvironmentID: "env_default",
		AgentID:       "agt_1",
		Severity:      "low",
		Message:       "perf",
		OccurredAt:    now.Add(-10 * time.Second),
		Attributes:    map[string]any{"cpu_overhead_pct": 2.5},
	}); err != nil {
		t.Fatalf("ingest perf event: %v", err)
	}

	recorder := newMetricsRecorder()
	body := recorder.render(ctx, spy, clock)

	if spy.listEventsCalls.Load() != 0 {
		t.Fatalf("expected /metrics to never call full ListEvents scan, got %d calls", spy.listEventsCalls.Load())
	}
	if spy.eventFreshnessCalls.Load() != 1 {
		t.Fatalf("expected /metrics to call lightweight EventFreshness once, got %d calls", spy.eventFreshnessCalls.Load())
	}
	for _, forbidden := range []string{`agent_id="`, `hostname="`, `version="`, "host-alpha", "host-beta"} {
		if strings.Contains(body, forbidden) {
			t.Fatalf("expected low-cardinality /metrics to omit %q, got:\n%s", forbidden, body)
		}
	}
	for _, want := range []string{
		"ohmyrasp_agents_total 2",
		"ohmyrasp_agents_online 2",
		`ohmyrasp_agents_by_status{application_id="app_default",environment_id="env_default",status="online"} 2`,
		`ohmyrasp_agent_last_seen_timestamp_seconds{application_id="app_default",environment_id="env_default",status="online"} `,
		`ohmyrasp_event_ingest_lag_seconds{type="attack"} 30`,
		`ohmyrasp_agent_cpu_overhead_percent 2.5`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("expected /metrics to contain %q, got:\n%s", want, body)
		}
	}
}

func TestMetricsSingleflightCoalescesConcurrentRefreshes(t *testing.T) {
	now := time.Date(2026, 6, 2, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	spy := &spyMetricsStore{
		MemoryStore: testMemoryStore(clock),
		delay:       40 * time.Millisecond,
	}
	recorder := newMetricsRecorder()

	const scrapers = 12
	var wg sync.WaitGroup
	results := make([]string, scrapers)
	for i := 0; i < scrapers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			results[idx] = recorder.renderCached(context.Background(), spy, clock, 10*time.Second)
		}(i)
	}
	wg.Wait()

	if calls := spy.statusGroupCalls.Load(); calls != 1 {
		t.Fatalf("expected singleflight to coalesce %d concurrent scrapes into 1 store refresh, got %d", scrapers, calls)
	}
	for i := 1; i < scrapers; i++ {
		if results[i] != results[0] {
			t.Fatalf("expected all coalesced scrapes to receive identical payload")
		}
	}
}

func TestDerivedOfflineStatusAcrossAgentsOverviewAndMetrics(t *testing.T) {
	var mu sync.Mutex
	current := time.Date(2026, 6, 2, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return current
	}
	advance := func(d time.Duration) {
		mu.Lock()
		current = current.Add(d)
		mu.Unlock()
	}

	store := testMemoryStore(clock).WithAgentOfflineTTL(90 * time.Second)
	ctx := context.Background()
	agentA, err := store.RegisterAgent(ctx, "app_default", "dev-app-secret", control.Agent{
		EnvironmentID: "env_default",
		Hostname:      "agent-stale",
		Runtime:       "java",
		Version:       "1.0.0",
	})
	if err != nil {
		t.Fatalf("register stale agent: %v", err)
	}

	// Advance 60s and register a fresh agent.
	advance(60 * time.Second)
	agentB, err := store.RegisterAgent(ctx, "app_default", "dev-app-secret", control.Agent{
		EnvironmentID: "env_default",
		Hostname:      "agent-fresh",
		Runtime:       "java",
		Version:       "1.0.0",
	})
	if err != nil {
		t.Fatalf("register fresh agent: %v", err)
	}

	// Advance another 31s: agentA is 91s old (> 90s TTL -> offline), agentB is 31s old (online).
	advance(31 * time.Second)

	agents, err := store.ListAgents(ctx, control.AgentQuery{})
	if err != nil {
		t.Fatalf("list agents: %v", err)
	}
	statusByID := map[string]string{}
	for _, a := range agents.Items {
		statusByID[a.ID] = a.Connectivity
	}
	if statusByID[agentA.ID] != "offline" || statusByID[agentB.ID] != "online" {
		t.Fatalf("expected agentA=offline agentB=online, got %#v", statusByID)
	}

	body := newMetricsRecorder().render(ctx, store, clock)
	for _, want := range []string{
		"ohmyrasp_agents_total 2",
		"ohmyrasp_agents_online 1",
		`ohmyrasp_agents_by_status{application_id="app_default",environment_id="env_default",status="offline"} 1`,
		`ohmyrasp_agents_by_status{application_id="app_default",environment_id="env_default",status="online"} 1`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("expected derived offline metric %q, got:\n%s", want, body)
		}
	}
}

type fleetCPUMetricsStore struct {
	*control.MemoryStore
	fleetMaxCPU float64
}

func (s *fleetCPUMetricsStore) Observability(ctx context.Context, query control.ObservabilityQuery) (control.ObservabilityReport, error) {
	report, err := s.MemoryStore.Observability(ctx, query)
	if err != nil {
		return report, err
	}
	// Simulate top-100 hook-latency truncation omitting the highest-CPU agent.
	report.AgentOverhead.Items = []control.AgentOverhead{{AgentID: "agt_low_cpu", Samples: 10, CPUOverheadPCT: 1.5}}
	maxCPU := s.fleetMaxCPU
	report.MaxAgentCPUOverheadPCT = &maxCPU
	return report, nil
}

func TestMetricsStatusCanonicalizationAndFleetMaxCPU(t *testing.T) {
	now := time.Date(2026, 6, 2, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	mem := testMemoryStore(clock)
	ctx := context.Background()

	a1, err := mem.RegisterAgent(ctx, "app_default", "dev-app-secret", control.Agent{
		EnvironmentID: "env_default",
		Hostname:      "host-upper",
		Runtime:       "java",
		Version:       "1.0.0",
	})
	if err != nil {
		t.Fatalf("register a1: %v", err)
	}
	a2, err := mem.RegisterAgent(ctx, "app_default", "dev-app-secret", control.Agent{
		EnvironmentID: "env_default",
		Hostname:      "host-weird",
		Runtime:       "java",
		Version:       "1.0.0",
	})
	if err != nil {
		t.Fatalf("register a2: %v", err)
	}
	if updated, err := mem.HeartbeatAgent(ctx, a1.ID, "  ONLINE  "); err != nil || updated.Status != "  ONLINE  " {
		t.Fatalf("expected the heartbeat status as sent, got %q err=%v", updated.Status, err)
	}
	if _, err := mem.HeartbeatAgent(ctx, a2.ID, "custom_unbounded_label_999"); !errors.Is(err, control.ErrInvalid) {
		t.Fatalf("a heartbeat must refuse a status outside the known set, got %v", err)
	}
	if _, err := mem.HeartbeatAgent(ctx, a2.ID, "disabled"); err != nil {
		t.Fatalf("heartbeat a2: %v", err)
	}

	store := &fleetCPUMetricsStore{MemoryStore: mem, fleetMaxCPU: 37.25}
	body := newMetricsRecorder().render(ctx, store, clock)

	if strings.Contains(body, "custom_unbounded_label_999") {
		t.Fatalf("a refused status reached the metrics:\n%s", body)
	}
	for _, want := range []string{
		`ohmyrasp_agents_by_status{application_id="app_default",environment_id="env_default",status="online"} 1`,
		`ohmyrasp_agents_by_status{application_id="app_default",environment_id="env_default",status="disabled"} 1`,
		"ohmyrasp_agent_cpu_overhead_percent 37.25",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("expected metric %q, got:\n%s", want, body)
		}
	}
}

type backlogMetricsStore struct {
	*control.MemoryStore
	backlog control.EventAnalyticsBacklog
	err     error
}

func (s backlogMetricsStore) EventAnalyticsBacklog(context.Context) (control.EventAnalyticsBacklog, error) {
	return s.backlog, s.err
}

// /metrics shows the analytics work a store owes, each count under its own
// name, and none of it when the store cannot count it.
func TestMetricsShowTheEventAnalyticsBacklog(t *testing.T) {
	clock := func() time.Time { return time.Date(2026, 6, 2, 12, 0, 0, 0, time.UTC) }
	store := backlogMetricsStore{MemoryStore: testMemoryStore(clock), backlog: control.EventAnalyticsBacklog{
		Unprojected: 7, QuarantinedProjections: 2, OutstandingRetractions: 5, QuarantinedRetractions: 1,
	}}
	body := newMetricsRecorder().render(t.Context(), store, clock)
	for _, want := range []string{
		"ohmyrasp_event_outbox_undelivered 7\n",
		"ohmyrasp_event_retractions_outstanding 5\n",
		`ohmyrasp_event_analytics_quarantined{work="projection"} 2` + "\n",
		`ohmyrasp_event_analytics_quarantined{work="retraction"} 1` + "\n",
		`ohmyrasp_metrics_scrape_error{source="event_outbox"} 0` + "\n",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("expected /metrics to contain %q, got:\n%s", want, body)
		}
	}
	store.err = context.DeadlineExceeded
	body = newMetricsRecorder().render(t.Context(), store, clock)
	if !strings.Contains(body, `ohmyrasp_metrics_scrape_error{source="event_outbox"} 1`) || strings.Contains(body, "ohmyrasp_event_retractions_outstanding") {
		t.Fatalf("expected a failed count to show as a scrape error and no backlog, got:\n%s", body)
	}
}
