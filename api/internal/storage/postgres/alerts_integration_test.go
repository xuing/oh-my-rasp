package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/storage/migrations"
)

// Rules saved before conditions and targets were validated come back as
// stored, never fire, and can still be renamed without being repaired.
func TestPostgresLegacyAlertRulesAreReadAndEditedAsStored(t *testing.T) {
	store, adminID := openScratchStore(t)
	ctx := t.Context()
	app, err := store.CreateApplication(ctx, adminID, control.Application{Name: "Legacy alerts " + control.NewID("app")})
	if err != nil {
		t.Fatal(err)
	}
	env, err := store.CreateEnvironment(ctx, adminID, app.ID, control.Environment{Name: "prod", Kind: "production"})
	if err != nil {
		t.Fatal(err)
	}
	agent, err := store.RegisterAgent(ctx, app.ID, app.Secret, control.Agent{EnvironmentID: env.ID, Hostname: "legacy-1", Version: "1.0.0"})
	if err != nil {
		t.Fatal(err)
	}
	id := control.NewID("alr")
	if _, err := store.db.ExecContext(ctx, `
		INSERT INTO alert_rules (id, organization_id, application_id, name, enabled, event_type, severity, condition, target)
		VALUES ($1, $2, $3, 'Legacy', true, 'attack', 'high', 'colour == red', 'security-operations')
	`, id, store.organizationID, app.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.IngestEvent(ctx, control.SecurityEvent{Type: "attack", ApplicationID: app.ID, EnvironmentID: env.ID, AgentID: agent.ID, Severity: "high", Message: "probe"}); err != nil {
		t.Fatal(err)
	}
	if got, err := store.ListAlertDeliveries(ctx, control.AlertDeliveryQuery{RuleID: id}); err != nil || len(got) != 0 {
		t.Fatalf("a rule with an unreadable condition never fires: %v %v", got, err)
	}
	name := "Legacy, renamed"
	updated, err := store.UpdateAlertRule(ctx, adminID, id, control.AlertRulePatch{Name: &name})
	if err != nil || updated.Condition != "colour == red" || updated.Target != "security-operations" {
		t.Fatalf("a patch that leaves condition and target out keeps them: %#v %v", updated, err)
	}
	if _, err := control.ParseAlertConditions(updated.Condition); err == nil {
		t.Fatal("the stored condition is still unreadable")
	}
	badTarget := "security-operations"
	if _, err := store.UpdateAlertRule(ctx, adminID, id, control.AlertRulePatch{Target: &badTarget}); !errors.Is(err, control.ErrInvalid) {
		t.Fatalf("a submitted target is validated: %v", err)
	}
}

// The migration disables enabled rules whose target cannot be delivered to,
// such as the placeholder rules earlier releases seeded, cancels what those
// rules had queued, and leaves everything else alone.
func TestAlertRuleMigrationDisablesRulesWithoutAWebTargetAndCancelsTheirDeliveries(t *testing.T) {
	db := openScratchDB(t)
	ctx := t.Context()
	if _, err := db.ExecContext(ctx, `INSERT INTO organizations (id, name) VALUES ('org_m', 'M')`); err != nil {
		t.Fatal(err)
	}
	for id, target := range map[string]string{"alr_a": "security-operations", "alr_b": "webhook://ops", "alr_c": "https://hooks.example.test/a", "alr_d": "HTTP://hooks.example.test/a"} {
		if _, err := db.ExecContext(ctx, `INSERT INTO alert_rules (id, organization_id, name, event_type, severity, target) VALUES ($1, 'org_m', $1, 'attack', 'high', $2)`, id, target); err != nil {
			t.Fatal(err)
		}
	}
	// History as an installation has it: every rule queued retries, was
	// claimed, delivered or failed, and one rule is already disabled.
	if _, err := db.ExecContext(ctx, `INSERT INTO alert_rules (id, organization_id, name, enabled, event_type, severity, target) VALUES ('alr_e', 'org_m', 'e', false, 'attack', 'high', 'security-operations')`); err != nil {
		t.Fatal(err)
	}
	for _, rule := range []string{"alr_a", "alr_b", "alr_c", "alr_d", "alr_e"} {
		for _, status := range []string{"queued", "queued", "delivered", "failed"} {
			id := rule + "_" + status + control.NewID("")
			if _, err := db.ExecContext(ctx, `INSERT INTO event_ingest_outbox (id, type, application_id, environment_id, agent_id, message, occurred_at) VALUES ($1, 'attack', 'a', 'e', 'g', 'm', now())`, id); err != nil {
				t.Fatal(err)
			}
			if _, err := db.ExecContext(ctx, `
				INSERT INTO alert_deliveries (id, organization_id, alert_rule_id, alert_rule_name, event_id, event_type, severity, target, status, last_error, claimed_by, lease_until, next_attempt_at)
				VALUES ($1, 'org_m', $2, $2, $1, 'attack', 'high', 'x', $3, 'earlier failure', 'worker', now() + interval '1 minute', now() + interval '1 minute')`, id, rule, status); err != nil {
				t.Fatal(err)
			}
		}
	}
	all, err := migrations.List(migrations.Postgres)
	if err != nil {
		t.Fatal(err)
	}
	for _, migration := range all {
		if strings.Contains(migration.Name, "soft_delete_alert_rules") {
			if _, err := db.ExecContext(ctx, migration.SQL); err != nil {
				t.Fatalf("migration is not repeatable: %v", err)
			}
		}
	}
	rows, err := db.QueryContext(ctx, `SELECT id, enabled FROM alert_rules`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var enabled bool
		if err := rows.Scan(&id, &enabled); err != nil {
			t.Fatal(err)
		}
		if want := id == "alr_c" || id == "alr_d"; enabled != want {
			t.Errorf("%s: enabled=%v, want %v", id, enabled, want)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	// Only the deliveries of the rules the migration disabled are cancelled;
	// alr_e was disabled before and its queue is left as it was.
	delivered, err := db.QueryContext(ctx, `
		SELECT alert_rule_id, status, count(*), count(claimed_by), count(lease_until), count(next_attempt_at), min(last_error)
		FROM alert_deliveries GROUP BY 1, 2 ORDER BY 1, 2`)
	if err != nil {
		t.Fatal(err)
	}
	defer delivered.Close()
	for delivered.Next() {
		var rule, status, lastError string
		var count, claimed, leased, retrying int
		if err := delivered.Scan(&rule, &status, &count, &claimed, &leased, &retrying, &lastError); err != nil {
			t.Fatal(err)
		}
		cancelled := status == "cancelled"
		switch {
		case (rule == "alr_a" || rule == "alr_b") && status == "queued":
			t.Errorf("%s: %d deliveries stayed queued for a rule the migration disabled", rule, count)
		case cancelled && (rule != "alr_a" && rule != "alr_b" || count != 2 || claimed+leased+retrying != 0):
			t.Errorf("%s: unexpected cancelled deliveries: %d with %d claims, %d leases, %d retry times", rule, count, claimed, leased, retrying)
		case status == "queued" && (count != 2 || claimed != 2 || leased != 2 || retrying != 2):
			t.Errorf("%s: a queue the migration must not touch changed: %d deliveries, %d claims, %d leases, %d retry times", rule, count, claimed, leased, retrying)
		}
	}
	if err := delivered.Err(); err != nil {
		t.Fatal(err)
	}
}

// Disabling a rule has to wait for an ingest that already read it, and then
// cancel what that ingest queued. The ingest is held at its delivery insert, by
// a trigger that waits for an advisory lock this test owns, so the order is
// the same on every run: the ingest has read the enabled rule, the disable
// waits, the ingest commits, the cancellation removes the delivery.
func TestPostgresDisablingARuleWaitsForAnIngestThatReadItAndCancelsWhatItQueued(t *testing.T) {
	for name, ingest := range map[string]func(*Store, control.SecurityEvent) error{
		"single event": func(store *Store, event control.SecurityEvent) error {
			_, err := store.IngestEvent(context.Background(), event)
			return err
		},
		"batch": func(store *Store, event control.SecurityEvent) error {
			event.ID = control.NewID("client")
			_, err := store.IngestEventsBatch(context.Background(), []control.SecurityEvent{event})
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			store, adminID := openScratchStore(t)
			ctx := t.Context()
			app, err := store.CreateApplication(ctx, adminID, control.Application{Name: "Race alerts"})
			if err != nil {
				t.Fatal(err)
			}
			env, err := store.CreateEnvironment(ctx, adminID, app.ID, control.Environment{Name: "prod", Kind: "production"})
			if err != nil {
				t.Fatal(err)
			}
			agent, err := store.RegisterAgent(ctx, app.ID, app.Secret, control.Agent{EnvironmentID: env.ID, Hostname: "race-1", Version: "1.0.0"})
			if err != nil {
				t.Fatal(err)
			}
			rule, err := store.CreateAlertRule(ctx, adminID, control.AlertRule{ApplicationID: app.ID, Name: "Race", Enabled: true, EventType: "attack", Severity: "high", Target: "https://hooks.example.test/race"})
			if err != nil {
				t.Fatal(err)
			}

			key := time.Now().UnixNano()%1_000_000_000 + 1_000_000
			for _, statement := range []string{
				fmt.Sprintf(`CREATE FUNCTION hold_alert_delivery() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_advisory_xact_lock(%d); RETURN NEW; END $$`, key),
				`CREATE TRIGGER hold_alert_delivery BEFORE INSERT ON alert_deliveries FOR EACH ROW EXECUTE FUNCTION hold_alert_delivery()`,
			} {
				if _, err := store.db.ExecContext(ctx, statement); err != nil {
					t.Fatal(err)
				}
			}
			holder, err := store.db.Conn(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer holder.Close()
			if _, err := holder.ExecContext(ctx, `SELECT pg_advisory_lock($1)`, key); err != nil {
				t.Fatal(err)
			}

			ingested, disabled := make(chan error, 1), make(chan error, 1)
			go func() {
				ingested <- ingest(store, control.SecurityEvent{Type: "attack", ApplicationID: app.ID, EnvironmentID: env.ID, AgentID: agent.ID, Severity: "high", Message: "race"})
			}()
			waitForPostgres(t, store.db, `SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND objsubid = 1 AND objid = $1 AND NOT granted`, key,
				"the ingest to wait at its delivery insert", ingested)
			go func() {
				off := false
				_, err := store.UpdateAlertRule(context.Background(), adminID, rule.ID, control.AlertRulePatch{Enabled: &off})
				disabled <- err
			}()
			waitForPostgres(t, store.db, `SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock' AND query LIKE '%FOR UPDATE OF r%' AND datname = current_database()`, nil,
				"the disable to wait for the ingest's share lock on the rule", disabled)

			if _, err := holder.ExecContext(ctx, `SELECT pg_advisory_unlock($1)`, key); err != nil {
				t.Fatal(err)
			}
			for _, done := range []chan error{ingested, disabled} {
				if err := <-done; err != nil {
					t.Fatal(err)
				}
			}
			got, err := store.ListAlertDeliveries(ctx, control.AlertDeliveryQuery{RuleID: rule.ID})
			if err != nil || len(got) != 1 || got[0].Status != "cancelled" {
				t.Fatalf("the delivery the ingest queued is cancelled by the disable: %+v %v", got, err)
			}
		})
	}
}

// waitForPostgres polls until the query counts a row, or fails once the
// operation the test waits for has finished instead (it did not block) or
// ten seconds passed.
func waitForPostgres(t *testing.T, db *sql.DB, query string, arg any, what string, finished <-chan error) {
	t.Helper()
	var args []any
	if arg != nil {
		args = append(args, arg)
	}
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		var count int
		if err := db.QueryRowContext(t.Context(), query, args...).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count > 0 {
			return
		}
		select {
		case err := <-finished:
			t.Fatalf("expected %s, but the operation finished (%v)", what, err)
		default:
		}
	}
	t.Fatalf("timed out waiting for %s", what)
}

// Cancelled is a stored delivery status, and the check that allows it was
// validated by the migration that follows the one that added it.
func TestAlertDeliveryStatusCheckAllowsCancelledAndIsValidated(t *testing.T) {
	db := openScratchDB(t)
	ctx := t.Context()
	var validated bool
	if err := db.QueryRowContext(ctx, `SELECT convalidated FROM pg_constraint WHERE conname = 'alert_deliveries_status_check' AND conrelid = 'alert_deliveries'::regclass`).Scan(&validated); err != nil || !validated {
		t.Fatalf("the status check must exist and be validated: %v %v", validated, err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO organizations (id, name) VALUES ('org_c', 'C')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO alert_rules (id, organization_id, name, event_type, severity, target) VALUES ('alr_c', 'org_c', 'c', 'attack', 'high', 'https://hooks.example.test/a')`); err != nil {
		t.Fatal(err)
	}
	for i, status := range []string{"queued", "delivered", "failed", "cancelled", "dispatching"} {
		id := fmt.Sprintf("evt_c%d", i)
		if _, err := db.ExecContext(ctx, `INSERT INTO event_ingest_outbox (id, type, application_id, environment_id, agent_id, message, occurred_at) VALUES ($1, 'attack', 'a', 'e', 'g', 'm', now())`, id); err != nil {
			t.Fatal(err)
		}
		_, err := db.ExecContext(ctx, `INSERT INTO alert_deliveries (id, organization_id, alert_rule_id, alert_rule_name, event_id, event_type, severity, target, status) VALUES ($1, 'org_c', 'alr_c', 'c', $1, 'attack', 'high', 'x', $2)`, id, status)
		if allowed := status != "dispatching"; allowed != (err == nil) {
			t.Errorf("status %q: allowed=%v, got %v", status, allowed, err)
		}
	}
}
