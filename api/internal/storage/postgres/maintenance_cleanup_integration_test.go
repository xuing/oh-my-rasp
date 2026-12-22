package postgres

import (
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/tenancy"
)

// cleanupState is what a cleanup can change, as the database holds it: the
// application's events, every month's generation, the analytics cleanups
// owed and the cleanups audited.
type cleanupState struct {
	events, generations, owed, audited int64
}

func (r *eventReplicas) cleanupState(t *testing.T) cleanupState {
	t.Helper()
	var state cleanupState
	if err := r.plain.db.QueryRowContext(t.Context(), `SELECT
		(SELECT COUNT(*) FROM event_ingest_outbox WHERE application_id = $1),
		(SELECT COALESCE(SUM(generation), 0) FROM event_months),
		(SELECT COUNT(*) FROM analytics_cleanups),
		(SELECT COUNT(*) FROM audit_logs WHERE action = 'maintenance.cleanup')`, r.fixture.app.ID,
	).Scan(&state.events, &state.generations, &state.owed, &state.audited); err != nil {
		t.Fatal(err)
	}
	return state
}

// eventAt stores an event of the fixture's application that occurred at.
func (r *eventReplicas) eventAt(t *testing.T, store *Store, at time.Time) {
	t.Helper()
	event := r.fixture.event("aged")
	event.Type, event.Attributes, event.OccurredAt = "attack", map[string]any{"latency_us": 100}, control.MustEventTime(at)
	if _, err := store.IngestEvent(r.fixture.asAgent(t, store), event); err != nil {
		t.Fatal(err)
	}
}

func (r *eventReplicas) cleanEvents(t *testing.T, store *Store, before time.Time, dryRun bool) (control.MaintenanceCleanupReport, error) {
	t.Helper()
	request := control.MaintenanceCleanupRequest{ApplicationID: r.fixture.app.ID, Before: before, DryRun: dryRun, IncludeEvents: true}
	if !dryRun {
		request.Confirmation = control.CleanupConfirmation
	}
	return store.MaintenanceCleanup(r.admin.In(t.Context()), request)
}

// A cleanup deletes, bumps the months it took events from, owes analytics
// its cleanup and audits it in one transaction: when its audit entry cannot
// be written, nothing of it is left, and once it can, all of it is.
func TestPostgresAnAppliedCleanupIsAuditedInItsOwnTransaction(t *testing.T) {
	r := openEventReplicas(t)
	store := r.withAnalytics()
	march := time.Date(2026, 3, 10, 9, 0, 0, 0, time.UTC)
	r.eventAt(t, store, march)
	r.eventAt(t, store, march.AddDate(0, 1, 0))
	before := r.cleanupState(t)

	if _, err := r.plain.db.ExecContext(t.Context(), `
		CREATE FUNCTION refuse_cleanup_audit() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			IF NEW.action = 'maintenance.cleanup' THEN RAISE EXCEPTION 'the audit log refuses the entry'; END IF;
			RETURN NEW;
		END $$;
		CREATE TRIGGER refuse_cleanup_audit BEFORE INSERT ON audit_logs FOR EACH ROW EXECUTE FUNCTION refuse_cleanup_audit();
	`); err != nil {
		t.Fatal(err)
	}
	if _, err := r.cleanEvents(t, store, march.AddDate(0, 2, 0), false); err == nil {
		t.Fatal("expected the cleanup to fail with its audit entry")
	}
	if after := r.cleanupState(t); after != before {
		t.Fatalf("a cleanup whose audit failed left %+v, expected %+v", after, before)
	}

	if _, err := r.plain.db.ExecContext(t.Context(), `DROP TRIGGER refuse_cleanup_audit ON audit_logs`); err != nil {
		t.Fatal(err)
	}
	report, err := r.cleanEvents(t, store, march.AddDate(0, 2, 0), false)
	if err != nil || report.Counts.Events != 2 || report.Analytics != control.CleanupAnalyticsQueued {
		t.Fatalf("cleanup: %+v (%v)", report, err)
	}
	want := cleanupState{events: 0, generations: before.generations + 2, owed: 1, audited: 1}
	if after := r.cleanupState(t); after != want {
		t.Fatalf("an applied cleanup left %+v, expected %+v", after, want)
	}
}

// A dry run counts what a cleanup would take and changes nothing: no event,
// generation, analytics cleanup or audit entry.
func TestPostgresADryRunWritesNothing(t *testing.T) {
	r := openEventReplicas(t)
	store := r.withAnalytics()
	march := time.Date(2026, 3, 10, 9, 0, 0, 0, time.UTC)
	r.eventAt(t, store, march)
	before := r.cleanupState(t)
	report, err := r.cleanEvents(t, store, march.AddDate(0, 1, 0), true)
	if err != nil || report.Counts.Events != 1 || !report.DryRun || report.Analytics != control.CleanupAnalyticsSkipped {
		t.Fatalf("dry run: %+v (%v)", report, err)
	}
	if after := r.cleanupState(t); after != before {
		t.Fatalf("a dry run left %+v, expected %+v", after, before)
	}
}

// Analytics follows a cleanup through the reconciler alone: once it runs,
// an analytics read no longer counts the events of the cleaned months, nor
// the rule overhead rollups from before the cutoff, and keeps what is newer.
func TestPostgresAnalyticsNoLongerCountsWhatACleanupTook(t *testing.T) {
	e := openProjectionEnv(t)
	cutoff := time.Now().UTC().Truncate(time.Microsecond).AddDate(0, -2, 0)
	e.eventAt(t, e.store, cutoff.AddDate(0, -1, 0))
	e.eventAt(t, e.store, cutoff.AddDate(0, -3, 0))
	e.attack(t, 300)
	for _, bucket := range []time.Time{cutoff.AddDate(0, -1, 0), time.Now().UTC()} {
		if err := e.store.RecordRuleOverhead(e.fixture.asAgent(t, e.store), []control.RuleOverheadSample{{
			BucketStart: bucket, ApplicationID: e.fixture.app.ID, EnvironmentID: e.fixture.env.ID, RuleID: "rul_sql", Hook: "sql", Executions: 10, TotalNS: 1000, MaxNS: 100,
		}}); err != nil {
			t.Fatal(err)
		}
	}
	e.reconcile(t)
	if samples, executions := e.samples(t), e.executions(t); samples != 3 || executions != 20 {
		t.Fatalf("expected analytics to count every event and rollup first, got %d samples and %d executions", samples, executions)
	}

	if report, err := e.cleanEvents(t, e.store, cutoff, false); err != nil || report.Counts.Events != 2 {
		t.Fatalf("cleanup: %+v (%v)", report, err)
	}
	if samples := e.samples(t); samples != 3 {
		t.Fatalf("expected analytics unchanged until the reconciler runs, got %d samples", samples)
	}
	if rebuilt := e.reconcile(t); rebuilt != 2 {
		t.Fatalf("expected the two cleaned months rebuilt, got %d", rebuilt)
	}
	if samples, executions := e.samples(t), e.executions(t); samples != 1 || executions != 10 {
		t.Fatalf("expected analytics to count the newer event and rollup alone, got %d samples and %d executions", samples, executions)
	}
	if owed := e.cleanupState(t).owed; owed != 0 {
		t.Fatalf("expected the applied analytics cleanup forgotten, %d owed", owed)
	}
}

// executions is how many rule executions analytics counts for the fixture's
// application.
func (e *projectionEnv) executions(t *testing.T) int {
	t.Helper()
	report, err := e.store.Observability(tenancy.WithScope(t.Context(), tenancy.Only(e.fixture.app.ID)), control.ObservabilityQuery{ApplicationID: e.fixture.app.ID})
	if err != nil || !report.RuleOverhead.Available {
		t.Fatalf("observability: %+v (%v)", report.RuleOverhead, err)
	}
	total := 0
	for _, item := range report.RuleOverhead.Items {
		total += item.Executions
	}
	return total
}
