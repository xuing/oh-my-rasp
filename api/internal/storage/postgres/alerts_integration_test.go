package postgres

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/storage/migrations"
)

// forgetAlertFootprint removes what a test leaves in the shared integration
// database: other tests read it as it is (the outbox drain test expects an
// empty outbox after one batch, the audit test finds its entries among the
// newest 500, and an organization-wide rule would fire on their events).
func forgetAlertFootprint(t *testing.T, store *Store) {
	t.Helper()
	since := time.Now().Add(-time.Second)
	t.Cleanup(func() {
		for _, statement := range []string{
			`DELETE FROM event_ingest_outbox WHERE ingested_at >= $1`,
			`DELETE FROM alert_rules WHERE created_at >= $1`,
			`DELETE FROM audit_logs WHERE created_at >= $1`,
		} {
			if _, err := store.db.ExecContext(context.Background(), statement, since); err != nil {
				t.Errorf("clean up: %v", err)
			}
		}
	})
}

// Rules saved before conditions and targets were validated come back as
// stored, never fire, and can still be renamed without being repaired.
func TestPostgresLegacyAlertRulesAreReadAndEditedAsStored(t *testing.T) {
	store, adminID := openSeededStore(t)
	forgetAlertFootprint(t, store)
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
// such as the placeholder rules earlier releases seeded, and leaves the rest.
func TestAlertRuleMigrationDisablesRulesWithoutAWebTarget(t *testing.T) {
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
}

// Ingest reads the rules it matches FOR SHARE and the update that disables a
// rule needs the row exclusively, so a delivery queued by an ingest that raced
// the disable is cancelled by it, and none is queued afterwards.
func TestPostgresDisablingARuleRacingIngestLeavesNothingQueued(t *testing.T) {
	store, adminID := openSeededStore(t)
	forgetAlertFootprint(t, store)
	ctx := t.Context()
	app, err := store.CreateApplication(ctx, adminID, control.Application{Name: "Race alerts " + control.NewID("app")})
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
	for round := 0; round < 5; round++ {
		rule, err := store.CreateAlertRule(ctx, adminID, control.AlertRule{ApplicationID: app.ID, Name: control.NewID("race"), Enabled: true, EventType: "attack", Severity: "high", Target: "https://hooks.example.test/race"})
		if err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		start := make(chan struct{})
		for worker := 0; worker < 4; worker++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				for i := 0; i < 15; i++ {
					if _, err := store.IngestEvent(ctx, control.SecurityEvent{Type: "attack", ApplicationID: app.ID, EnvironmentID: env.ID, AgentID: agent.ID, Severity: "high", Message: "race"}); err != nil {
						t.Errorf("ingest: %v", err)
						return
					}
				}
			}()
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			time.Sleep(15 * time.Millisecond)
			disabled := false
			if _, err := store.UpdateAlertRule(ctx, adminID, rule.ID, control.AlertRulePatch{Enabled: &disabled}); err != nil {
				t.Errorf("disable: %v", err)
			}
		}()
		close(start)
		wg.Wait()
		queued, err := store.ListAlertDeliveries(ctx, control.AlertDeliveryQuery{RuleID: rule.ID, Status: "queued"})
		if err != nil || len(queued) != 0 {
			t.Fatalf("round %d: %d deliveries stayed queued for a disabled rule (%v)", round, len(queued), err)
		}
	}
}
