package postgres

import (
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
)

// cleanupState is what a cleanup of events can change, as the database holds
// it: the application's events, its rule timings and the cleanups audited.
type cleanupState struct {
	events, timings, audited int64
}

func (r *eventReplicas) cleanupState(t *testing.T) cleanupState {
	t.Helper()
	var state cleanupState
	if err := r.plain.db.QueryRowContext(t.Context(), `SELECT
		(SELECT COUNT(*) FROM event_ingest_outbox WHERE application_id = $1),
		(SELECT COUNT(*) FROM rule_overhead_rollups WHERE application_id = $1),
		(SELECT COUNT(*) FROM audit_logs WHERE action = 'maintenance.cleanup')`, r.fixture.app.ID,
	).Scan(&state.events, &state.timings, &state.audited); err != nil {
		t.Fatal(err)
	}
	return state
}

// reportAt stores an event of the fixture's application that occurred at, and
// a rule timing of that minute.
func (r *eventReplicas) reportAt(t *testing.T, at time.Time) {
	t.Helper()
	agent := r.fixture.asAgent(t, r.plain)
	event := r.fixture.event("aged")
	event.Type, event.Attributes, event.OccurredAt = "attack", map[string]any{"latency_us": 100}, control.MustEventTime(at)
	if _, err := r.plain.IngestEvent(agent, event); err != nil {
		t.Fatal(err)
	}
	if err := r.plain.RecordRuleOverhead(agent, []control.RuleOverheadSample{{
		BucketStart: at, ApplicationID: r.fixture.app.ID, EnvironmentID: r.fixture.env.ID, RuleID: "sql_userinput", Hook: "sql", Executions: 10, TotalNS: 1000, MaxNS: 100,
	}}); err != nil {
		t.Fatal(err)
	}
}

func (r *eventReplicas) cleanEvents(t *testing.T, before time.Time, dryRun bool) (control.MaintenanceCleanupReport, error) {
	t.Helper()
	request := control.MaintenanceCleanupRequest{ApplicationID: r.fixture.app.ID, Before: before, DryRun: dryRun, IncludeEvents: true}
	if !dryRun {
		request.Confirmation = control.CleanupConfirmation
	}
	return r.plain.MaintenanceCleanup(r.admin.In(t.Context()), request)
}

// A cleanup deletes the events and rule timings before its cutoff, keeps what
// is newer, and audits itself in one transaction: when its audit entry cannot
// be written, nothing of it is left, and once it can, all of it is.
func TestAnAppliedCleanupIsAuditedInItsOwnTransaction(t *testing.T) {
	r := openEventReplicas(t)
	march := time.Date(2026, 3, 10, 9, 0, 0, 0, time.UTC)
	for _, at := range []time.Time{march, march.AddDate(0, 1, 0), march.AddDate(0, 2, 0)} {
		r.reportAt(t, at)
	}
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
	if _, err := r.cleanEvents(t, march.AddDate(0, 2, 0), false); err == nil {
		t.Fatal("expected the cleanup to fail with its audit entry")
	}
	if after := r.cleanupState(t); after != before {
		t.Fatalf("a cleanup whose audit failed left %+v, expected %+v", after, before)
	}

	if _, err := r.plain.db.ExecContext(t.Context(), `DROP TRIGGER refuse_cleanup_audit ON audit_logs`); err != nil {
		t.Fatal(err)
	}
	report, err := r.cleanEvents(t, march.AddDate(0, 2, 0), false)
	if want := (control.MaintenanceCleanupCounts{Events: 2, RuleOverhead: 2}); err != nil || report.Counts != want {
		t.Fatalf("cleanup: %+v, expected the counts %+v (%v)", report, want, err)
	}
	if after, want := r.cleanupState(t), (cleanupState{events: 1, timings: 1, audited: 1}); after != want {
		t.Fatalf("an applied cleanup left %+v, expected %+v", after, want)
	}
}

// A dry run counts what a cleanup would take and changes nothing.
func TestADryRunWritesNothing(t *testing.T) {
	r := openEventReplicas(t)
	march := time.Date(2026, 3, 10, 9, 0, 0, 0, time.UTC)
	r.reportAt(t, march)
	before := r.cleanupState(t)
	report, err := r.cleanEvents(t, march.AddDate(0, 1, 0), true)
	if want := (control.MaintenanceCleanupCounts{Events: 1, RuleOverhead: 1}); err != nil || report.Counts != want || !report.DryRun {
		t.Fatalf("dry run: %+v, expected the counts %+v (%v)", report, want, err)
	}
	if after := r.cleanupState(t); after != before {
		t.Fatalf("a dry run left %+v, expected %+v", after, before)
	}
}
