package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/httpapi"
	"github.com/ohmyrasp/control-plane/internal/storage/migrations"
	"github.com/ohmyrasp/control-plane/internal/storage/pgtest"
)

// Rules saved before conditions and targets were validated come back as
// stored, never fire, and can still be renamed without being repaired.
func TestPostgresLegacyAlertRulesAreReadAndEditedAsStored(t *testing.T) {
	store, admin := openScratchStore(t)
	ctx := t.Context()
	app, err := store.CreateApplication(ctx, admin.UserID, control.Application{Name: "Legacy alerts " + control.NewID("app")})
	if err != nil {
		t.Fatal(err)
	}
	env, err := store.CreateEnvironment(ctx, admin.UserID, app.ID, control.Environment{Name: "prod", Kind: "production"})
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
	updated, err := store.UpdateAlertRule(ctx, admin.UserID, id, control.AlertRulePatch{Name: &name})
	if err != nil || updated.Condition != "colour == red" || updated.Target != "security-operations" {
		t.Fatalf("a patch that leaves condition and target out keeps them: %#v %v", updated, err)
	}
	if _, err := control.ParseAlertConditions(updated.Condition, updated.LegacyCondition); err == nil {
		t.Fatal("the stored condition is still unreadable")
	}
	badTarget := "security-operations"
	if _, err := store.UpdateAlertRule(ctx, admin.UserID, id, control.AlertRulePatch{Target: &badTarget}); !errors.Is(err, control.ErrInvalid) {
		t.Fatalf("a submitted target is validated: %v", err)
	}
}

// The real migration runner upgrades a schema filled the way installations
// have it: placeholder rules are disabled, every disabled rule's activation
// ends and what it queued is cancelled, every existing delivery counts as
// queued in the first activation by an owner nobody recorded, and every other
// row stays exactly as it was. A rule moved to an application before the
// upgrade does not lend that application its organization-wide history.
func TestAlertMigrationUpgradesPopulatedHistory(t *testing.T) {
	db := scratchDBBefore(t, "soft_delete_alert_rules")
	ctx := t.Context()
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, query, args...); err != nil {
			t.Fatalf("%s: %v", query, err)
		}
	}
	exec(`INSERT INTO organizations (id, name) VALUES ('org_default', 'Default')`)
	exec(`INSERT INTO applications (id, organization_id, name, secret_hash, secret_preview) VALUES ('app_a', 'org_default', 'A', 'hash', 'preview')`)
	rules := []struct {
		id      string
		enabled bool
		target  string
	}{
		{"alr_live", true, "https://hooks.example.test/live"},
		{"alr_moved", true, "https://hooks.example.test/org-SECRET"},
		{"alr_paused", false, "https://hooks.example.test/paused"},
		{"alr_placeholder", true, "security-operations"},
	}
	kinds := []string{"delivered", "failed", "fresh", "held"}
	for _, rule := range rules {
		exec(`INSERT INTO alert_rules (id, organization_id, name, enabled, event_type, severity, target) VALUES ($1, 'org_default', $1, $2, 'attack', 'high', $3)`, rule.id, rule.enabled, rule.target)
		for _, kind := range kinds {
			id := rule.id + "_" + kind
			exec(`INSERT INTO event_ingest_outbox (id, type, application_id, environment_id, agent_id, message, occurred_at) VALUES ($1, 'attack', 'app_a', 'env', 'agt', 'm', '2026-01-01T00:00:00Z')`, id)
			exec(`INSERT INTO alert_deliveries (id, organization_id, application_id, alert_rule_id, alert_rule_name, event_id, event_type, severity, target, created_at) VALUES ($1, 'org_default', 'app_a', $2, $2, $1, 'attack', 'high', $3, '2026-01-01T00:00:00Z')`, id, rule.id, rule.target)
			switch kind {
			case "delivered":
				exec(`UPDATE alert_deliveries SET status = 'delivered', attempts = 1, attempt_count = 1, delivered_at = '2026-01-02T03:04:05.678901Z' WHERE id = $1`, id)
			case "failed":
				exec(`UPDATE alert_deliveries SET status = 'failed', attempts = 5, attempt_count = 4, last_error = 'webhook returned HTTP 500' WHERE id = $1`, id)
			case "held":
				exec(`UPDATE alert_deliveries SET attempts = 1, attempt_count = 2, last_error = 'earlier failure', claimed_by = 'old-worker',
					lease_until = '2030-01-01T00:00:07.123456Z', next_attempt_at = '2030-01-01T00:05:09.654321Z' WHERE id = $1`, id)
			}
		}
	}
	exec(`UPDATE alert_rules SET application_id = 'app_a', target = 'https://hooks.example.test/app-a' WHERE id = 'alr_moved'`)

	if err := migrations.Apply(ctx, db, migrations.Postgres); err != nil {
		t.Fatalf("upgrade: %v", err)
	}

	if got, want := queryLines(t, db, `SELECT id, enabled, activation, COALESCE(application_id, '-') FROM alert_rules ORDER BY id COLLATE "C"`), []string{
		"alr_live true 1 -", "alr_moved true 1 app_a", "alr_paused false 2 -", "alr_placeholder false 2 -",
	}; !slices.Equal(got, want) {
		t.Errorf("rules after the upgrade:\n got %q\nwant %q", got, want)
	}
	var want []string
	for _, rule := range rules {
		ended := !rule.enabled || !strings.HasPrefix(rule.target, "https://")
		for _, kind := range kinds {
			row := map[string]string{
				"delivered": "delivered 1 1 - - - - 2026-01-02T03:04:05.678901",
				"failed":    "failed 5 4 webhook-returned-HTTP-500 - - - -",
				"fresh":     "queued 0 0 - - - - -",
				"held":      "queued 1 2 earlier-failure old-worker 2030-01-01T00:00:07.123456 2030-01-01T00:05:09.654321 -",
			}[kind]
			if ended && kind == "fresh" {
				row = "cancelled 0 0 - - - - -"
			}
			if ended && kind == "held" {
				row = "cancelled 1 2 earlier-failure - - - -"
			}
			want = append(want, rule.id+"_"+kind+" "+row+" - "+rule.target+" activation=1 owner=unknown")
		}
	}
	got := queryLines(t, db, `
		SELECT id, status, attempts, attempt_count, COALESCE(NULLIF(replace(last_error, ' ', '-'), ''), '-'), COALESCE(claimed_by, '-'),
			COALESCE(to_char(lease_until AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US'), '-'),
			COALESCE(to_char(next_attempt_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US'), '-'),
			COALESCE(to_char(delivered_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US'), '-'),
			COALESCE(to_char(dispatching_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US'), '-'),
			target, 'activation=' || rule_activation,
			CASE WHEN ownership_known THEN 'owner=' || COALESCE(rule_application_id, 'organization') ELSE 'owner=unknown' END
		FROM alert_deliveries ORDER BY id COLLATE "C"`)
	if !slices.Equal(got, want) {
		t.Errorf("deliveries after the upgrade:\n got %q\nwant %q", got, want)
	}

	store := NewStore(db, time.Now)
	var recordedErrors int
	for _, delivery := range mustListDeliveries(t, store, control.AlertDeliveryQuery{}) {
		if delivery.LastError != "" {
			recordedErrors++
			if delivery.LastErrorSanitized {
				t.Errorf("an error recorded before the upgrade can hold the target and reads as unsanitized: %s %q", delivery.ID, delivery.LastError)
			}
		}
	}
	if recordedErrors != 2*len(rules) {
		t.Errorf("each rule's failed and held deliveries keep their errors: %d of %d", recordedErrors, 2*len(rules))
	}
	var moved []string
	for _, delivery := range mustListDeliveries(t, store, control.AlertDeliveryQuery{RuleID: "alr_moved"}) {
		moved = append(moved, delivery.ID)
		if delivery.RuleApplicationID != "" || delivery.Target != "https://hooks.example.test/org-SECRET" {
			t.Errorf("history of a rule moved before the upgrade stays organization-wide: %s owner %q target %q", delivery.ID, delivery.RuleApplicationID, delivery.Target)
		}
	}
	slices.Sort(moved)
	if want := []string{"alr_moved_delivered", "alr_moved_failed", "alr_moved_fresh", "alr_moved_held"}; !slices.Equal(moved, want) {
		t.Errorf("the moved rule lists all of its history: %q, want %q", moved, want)
	}
	if _, err := store.IngestEvent(ctx, control.SecurityEvent{Type: "attack", ApplicationID: "app_a", EnvironmentID: "env", AgentID: "agt", Severity: "high", Message: "after"}); err != nil {
		t.Fatal(err)
	}
	if got := queryLines(t, db, `SELECT alert_rule_id, rule_activation, ownership_known, COALESCE(rule_application_id, '-') FROM alert_deliveries WHERE created_at > '2026-06-01' ORDER BY alert_rule_id COLLATE "C"`); !slices.Equal(got, []string{
		"alr_live 1 true -", "alr_moved 1 true app_a",
	}) {
		t.Errorf("a delivery queued after the upgrade records its rule's owner and activation, and only live rules queue: %q", got)
	}
}

// Earlier versions stored any condition text. Through the upgrade, and for a
// rule an earlier replica inserts during it, a condition keeps the meaning it
// had: text that only looks like today's form stays unreadable and never
// fires, and legacy text fires as before.
func TestAlertMigrationKeepsEarlierConditionsLegacy(t *testing.T) {
	db := scratchDBBefore(t, "soft_delete_alert_rules")
	ctx := t.Context()
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, query, args...); err != nil {
			t.Fatalf("%s: %v", query, err)
		}
	}
	exec(`INSERT INTO organizations (id, name) VALUES ('org_default', 'Default')`)
	exec(`INSERT INTO applications (id, organization_id, name, secret_hash, secret_preview) VALUES ('app_a', 'org_default', 'A', 'hash', 'preview')`)
	const insertRule = `INSERT INTO alert_rules (id, organization_id, name, enabled, event_type, severity, condition, target)
		VALUES ($1, 'org_default', $1, true, 'attack', 'high', $2, 'https://hooks.example.test/notify')`
	exec(insertRule, "alr_legacy", "hook == sql")
	exec(insertRule, "alr_looks_current", `v2:hook equals "sql"`)
	exec(insertRule, "alr_true", "true")
	if err := migrations.Apply(ctx, db, migrations.Postgres); err != nil {
		t.Fatalf("upgrade: %v", err)
	}
	exec(insertRule, "alr_replica", `v2:hook equals "sql"`)

	store := NewStore(db, time.Now)
	if _, err := store.IngestEvent(ctx, control.SecurityEvent{Type: "attack", ApplicationID: "app_a", EnvironmentID: "env", AgentID: "agt", Hook: "sql", Severity: "high", Message: "after"}); err != nil {
		t.Fatal(err)
	}
	if got := queryLines(t, db, `SELECT alert_rule_id FROM alert_deliveries ORDER BY alert_rule_id COLLATE "C"`); !slices.Equal(got, []string{"alr_legacy", "alr_true"}) {
		t.Errorf("only the conditions that fired before fire after the upgrade: %q", got)
	}
	if got := queryLines(t, db, `SELECT id, legacy_condition FROM alert_rules ORDER BY id COLLATE "C"`); !slices.Equal(got, []string{
		"alr_legacy true", "alr_looks_current true", "alr_replica true", "alr_true true",
	}) {
		t.Errorf("every rule an earlier version stored is marked legacy: %q", got)
	}
}

// Disabling a rule has to wait for an ingest that already read it, and then
// cancel what that ingest queued. The ingest is held at its delivery insert by
// a trigger that waits for an advisory lock this test owns; each side runs on a
// connection of its own, so the test sees the ingest's backend wait for that
// lock and the disable's backend wait for the ingest's, in that order on every
// run.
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
			store, admin := openScratchStore(t)
			f := newPostgresAlertFixture(t, store, admin.UserID)
			rule := f.rule("Race", "https://hooks.example.test/race")
			hold := holdStatements(t, store.db, "BEFORE INSERT ON alert_deliveries FOR EACH ROW", "true")
			ingester, ingesterPID := pinnedStore(t, store, time.Now)
			disabler, disablerPID := pinnedStore(t, store, time.Now)

			ingested, disabled := make(chan error, 1), make(chan error, 1)
			go func() { ingested <- ingest(ingester, f.event()) }()
			hold.waitUntilHeld(t, ingesterPID, ingested)
			go func() {
				off := false
				_, err := disabler.UpdateAlertRule(context.Background(), admin.UserID, rule.ID, control.AlertRulePatch{Enabled: &off})
				disabled <- err
			}()
			waitUntilBlocked(t, store.db, disablerPID, ingesterPID, disabled)

			hold.release(t)
			for _, done := range []chan error{ingested, disabled} {
				if err := <-done; err != nil {
					t.Fatal(err)
				}
			}
			got := mustListDeliveries(t, store, control.AlertDeliveryQuery{RuleID: rule.ID})
			if len(got) != 1 || got[0].Status != "cancelled" {
				t.Fatalf("the delivery the ingest queued is cancelled by the disable: %+v", got)
			}
		})
	}
}

// A send is in flight when its rule is disabled, so the disable's cancellation
// leaves it alone. The disable is held after that statement, uncommitted,
// while the send's lease runs out and another worker reclaims the delivery,
// still reading the rule as enabled. That worker's dispatch waits for the
// disable, then sees the rule's new activation and refuses.
func TestPostgresReclaimDuringADisableCannotSend(t *testing.T) {
	store, admin := openScratchStore(t)
	ctx := t.Context()
	f := newPostgresAlertFixture(t, store, admin.UserID)
	rule := f.rule("Paused mid-send", "https://hooks.example.test/paused")
	f.ingest()
	disabler, disablerPID := pinnedStore(t, store, time.Now)
	reclaimer, reclaimerPID := pinnedStore(t, store, time.Now)
	id := claimOne(t, store, "worker-a")
	if err := store.BeginAlertDispatch(ctx, "worker-a", id, time.Minute); err != nil {
		t.Fatal(err)
	}

	hold := holdStatements(t, store.db, "AFTER UPDATE ON alert_deliveries FOR EACH STATEMENT", fmt.Sprintf("pg_backend_pid() = %d", disablerPID))
	disabled := make(chan error, 1)
	go func() { disabled <- f.disableOn(disabler, rule.ID) }()
	hold.waitUntilHeld(t, disablerPID, disabled)
	if _, err := store.db.ExecContext(ctx, `UPDATE alert_deliveries SET lease_until = clock_timestamp() - interval '1 second' WHERE id = $1`, id); err != nil {
		t.Fatal(err)
	}
	if got := claimOne(t, reclaimer, "worker-b"); got != id {
		t.Fatalf("worker-b reclaims the delivery while the disable is uncommitted, got %s", got)
	}
	dispatched := make(chan error, 1)
	go func() { dispatched <- reclaimer.BeginAlertDispatch(context.Background(), "worker-b", id, time.Minute) }()
	waitUntilBlocked(t, store.db, reclaimerPID, disablerPID, dispatched)

	hold.release(t)
	if err := <-disabled; err != nil {
		t.Fatal(err)
	}
	if err := <-dispatched; !errors.Is(err, control.ErrLeaseLost) {
		t.Fatalf("the reclaimed delivery must not be sent, got %v", err)
	}
	if got := mustListDeliveries(t, store, control.AlertDeliveryQuery{RuleID: rule.ID}); len(got) != 1 || got[0].Status != "cancelled" {
		t.Fatalf("the refused dispatch cancels the delivery: %+v", got)
	}
	if _, err := store.CompleteAlertDelivery(ctx, "worker-a", id, "delivered", "", 0); !errors.Is(err, control.ErrLeaseLost) {
		t.Fatalf("worker-a's send outlived its lease, got %v", err)
	}
}

// Installations could move a rule to another application before deliveries
// recorded their rule's owner, so a delivery of a live application can belong
// to a rule whose application is now deleted. That rule is gone with its
// application, so the delivery is not sent: a send claimed before the delete
// is refused, and the next claim cancels instead of claiming.
func TestPostgresDeliveryOfARuleWhoseApplicationWasDeletedIsNotSent(t *testing.T) {
	store, admin := openScratchStore(t)
	ctx := t.Context()
	f := newPostgresAlertFixture(t, store, admin.UserID)
	owner, err := store.CreateApplication(ctx, admin.UserID, control.Application{Name: "Later owner"})
	if err != nil {
		t.Fatal(err)
	}
	rule, err := store.CreateAlertRule(ctx, admin.UserID, control.AlertRule{Name: "Moved", Enabled: true, EventType: "attack", Severity: "high", Target: "https://hooks.example.test/moved"})
	if err != nil {
		t.Fatal(err)
	}
	f.ingest()
	f.ingest()
	claimed, err := store.ClaimAlertDeliveries(ctx, "worker-a", 1, time.Minute)
	if err != nil || len(claimed) != 1 {
		t.Fatalf("worker-a claims the older delivery: %+v %v", claimed, err)
	}
	if _, err := store.db.ExecContext(ctx, `UPDATE alert_rules SET application_id = $1 WHERE id = $2`, owner.ID, rule.ID); err != nil {
		t.Fatal(err)
	}
	if err := store.DeleteApplication(ctx, admin.UserID, owner.ID); err != nil {
		t.Fatal(err)
	}

	if err := store.BeginAlertDispatch(ctx, "worker-a", claimed[0].ID, time.Minute); !errors.Is(err, control.ErrLeaseLost) {
		t.Fatalf("a send of a rule whose application was deleted must not begin, got %v", err)
	}
	if again, err := store.ClaimAlertDeliveries(ctx, "worker-b", 10, time.Minute); err != nil || len(again) != 0 {
		t.Fatalf("nothing of the rule is claimed: %+v %v", again, err)
	}
	if got := queryLines(t, store.db, `SELECT status FROM alert_deliveries WHERE alert_rule_id = $1`, rule.ID); !slices.Equal(got, []string{"cancelled", "cancelled"}) {
		t.Fatalf("both deliveries are cancelled: %q", got)
	}
}

// A disable holds the rule, before it touches any delivery, while a worker
// begins sending one of the rule's deliveries. The dispatch waits for the rule
// rather than taking the delivery first, so the disable then cancels the
// delivery without a deadlock and the dispatch refuses.
func TestPostgresDisableAndDispatchTakeTheRuleFirst(t *testing.T) {
	store, admin := openScratchStore(t)
	f := newPostgresAlertFixture(t, store, admin.UserID)
	rule := f.rule("Contended", "https://hooks.example.test/contended")
	f.ingest()
	worker, workerPID := pinnedStore(t, store, time.Now)
	disabler, disablerPID := pinnedStore(t, store, time.Now)
	id := claimOne(t, worker, "worker-a")

	hold := holdStatements(t, store.db, "AFTER UPDATE ON alert_rules FOR EACH STATEMENT", fmt.Sprintf("pg_backend_pid() = %d", disablerPID))
	disabled, dispatched := make(chan error, 1), make(chan error, 1)
	go func() { disabled <- f.disableOn(disabler, rule.ID) }()
	hold.waitUntilHeld(t, disablerPID, disabled)
	go func() { dispatched <- worker.BeginAlertDispatch(context.Background(), "worker-a", id, time.Minute) }()
	waitUntilBlocked(t, store.db, workerPID, disablerPID, dispatched)

	hold.release(t)
	if err := <-disabled; err != nil {
		t.Fatalf("the disable completes: %v", err)
	}
	if err := <-dispatched; !errors.Is(err, control.ErrLeaseLost) {
		t.Fatalf("the dispatch refuses once the disable committed, without a deadlock, got %v", err)
	}
	if got := mustListDeliveries(t, store, control.AlertDeliveryQuery{RuleID: rule.ID}); len(got) != 1 || got[0].Status != "cancelled" {
		t.Fatalf("the disable cancelled the delivery: %+v", got)
	}
}

// Beginning a send and recording its outcome both wait for another
// transaction that holds the delivery's row, and the lease, live when the wait
// begins, runs out on the database's clock during it. Each then refuses,
// whatever the holder did with the row: only locked it, changed it and rolled
// back, or committed a change. Postgres reads a row again after a lock wait
// only in the last case, so a decision taken in the statement that waited
// would still have found the lease live in the first two.
func TestPostgresLeaseThatRanOutDuringALockWaitIsRefused(t *testing.T) {
	operations := map[string]struct {
		sending bool
		run     func(store *Store, id string) error
	}{
		"dispatch": {false, func(store *Store, id string) error {
			return store.BeginAlertDispatch(context.Background(), "worker-a", id, time.Minute)
		}},
		"completion": {true, func(store *Store, id string) error {
			_, err := store.CompleteAlertDelivery(context.Background(), "worker-a", id, "delivered", "", 0)
			return err
		}},
	}
	holders := map[string]struct {
		statement string
		end       func(*sql.Tx) error
	}{
		"lock only":               {`SELECT 1 FROM alert_deliveries WHERE id = $1 FOR UPDATE`, (*sql.Tx).Commit},
		"change and roll back":    {`UPDATE alert_deliveries SET claimed_by = 'someone-else' WHERE id = $1`, (*sql.Tx).Rollback},
		"commit an equal version": {`UPDATE alert_deliveries SET attempts = attempts WHERE id = $1`, (*sql.Tx).Commit},
	}
	for operationName, operation := range operations {
		for holderName, holding := range holders {
			t.Run(operationName+"/"+holderName, func(t *testing.T) {
				store, admin := openScratchStore(t)
				ctx := t.Context()
				f := newPostgresAlertFixture(t, store, admin.UserID)
				f.rule("Waited", "https://hooks.example.test/waited")
				f.ingest()
				worker, workerPID := pinnedStore(t, store, time.Now)
				id := claimOne(t, worker, "worker-a")
				if operation.sending {
					if err := worker.BeginAlertDispatch(ctx, "worker-a", id, time.Minute); err != nil {
						t.Fatal(err)
					}
				}
				if _, err := store.db.ExecContext(ctx, `UPDATE alert_deliveries SET lease_until = clock_timestamp() + interval '1 second' WHERE id = $1`, id); err != nil {
					t.Fatal(err)
				}

				holder, err := store.db.BeginTx(ctx, nil)
				if err != nil {
					t.Fatal(err)
				}
				defer rollback(holder)
				var holderPID int
				if err := holder.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&holderPID); err != nil {
					t.Fatal(err)
				}
				if _, err := holder.ExecContext(ctx, holding.statement, id); err != nil {
					t.Fatal(err)
				}
				done := make(chan error, 1)
				go func() { done <- operation.run(worker, id) }()
				waitUntilBlocked(t, store.db, workerPID, holderPID, done)
				var live bool
				if err := store.db.QueryRowContext(ctx, `SELECT lease_until > clock_timestamp() FROM alert_deliveries WHERE id = $1`, id).Scan(&live); err != nil || !live {
					t.Fatalf("the lease must still be live once the %s waits, or this proves nothing: live=%v %v", operationName, live, err)
				}
				waitForPostgres(t, store.db, "the lease to run out on the database's clock", done,
					`SELECT clock_timestamp() > lease_until FROM alert_deliveries WHERE id = $1`, id)
				if err := holding.end(holder); err != nil {
					t.Fatal(err)
				}
				if err := <-done; !errors.Is(err, control.ErrLeaseLost) {
					t.Fatalf("a lease that ran out during the wait must refuse the %s, got %v", operationName, err)
				}
				if got := claimOne(t, store, "worker-b"); got != id {
					t.Fatalf("the delivery is left for the next claim, got %s", got)
				}
			})
		}
	}
}

// A disable holds the rule while a worker records how a send ended, and the
// send's lease runs out meanwhile, so the disable's cancellation takes the
// delivery. The completion waits for the rule before it takes the delivery, so
// the disable cancels the delivery without a deadlock and the late completion
// loses its lease.
func TestPostgresDisableAndCompletionTakeTheRuleFirst(t *testing.T) {
	store, admin := openScratchStore(t)
	ctx := t.Context()
	f := newPostgresAlertFixture(t, store, admin.UserID)
	rule := f.rule("Contended completion", "https://hooks.example.test/contended")
	f.ingest()
	worker, workerPID := pinnedStore(t, store, time.Now)
	disabler, disablerPID := pinnedStore(t, store, time.Now)
	id := claimOne(t, worker, "worker-a")
	if err := worker.BeginAlertDispatch(ctx, "worker-a", id, time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.ExecContext(ctx, `UPDATE alert_deliveries SET lease_until = clock_timestamp() + interval '1 second' WHERE id = $1`, id); err != nil {
		t.Fatal(err)
	}

	hold := holdStatements(t, store.db, "AFTER UPDATE ON alert_rules FOR EACH STATEMENT", fmt.Sprintf("pg_backend_pid() = %d", disablerPID))
	disabled, completed := make(chan error, 1), make(chan error, 1)
	go func() { disabled <- f.disableOn(disabler, rule.ID) }()
	hold.waitUntilHeld(t, disablerPID, disabled)
	go func() {
		_, err := worker.CompleteAlertDelivery(context.Background(), "worker-a", id, "delivered", "", 0)
		completed <- err
	}()
	waitUntilBlocked(t, store.db, workerPID, disablerPID, completed)
	waitForPostgres(t, store.db, "the lease to run out on the database's clock", completed,
		`SELECT clock_timestamp() > lease_until FROM alert_deliveries WHERE id = $1`, id)

	hold.release(t)
	if err := <-disabled; err != nil {
		t.Fatalf("the disable completes: %v", err)
	}
	if err := <-completed; !errors.Is(err, control.ErrLeaseLost) {
		t.Fatalf("the completion refuses once the disable committed, without a deadlock, got %v", err)
	}
	if got := mustListDeliveries(t, store, control.AlertDeliveryQuery{RuleID: rule.ID}); len(got) != 1 || got[0].Status != "cancelled" {
		t.Fatalf("the disable cancelled the delivery whose lease ran out: %+v", got)
	}
}

// Two workers whose clocks are two hours apart share one delivery. The slow
// one claims it and is still sending; to the fast one's clock that lease
// ran out long ago, but leases are kept on the database's clock, so the fast
// worker finds nothing to send and the webhook is called once.
func TestPostgresWorkersWhoseClocksDisagreeCannotBothSend(t *testing.T) {
	store, admin := openScratchStore(t)
	ctx := t.Context()
	f := newPostgresAlertFixture(t, store, admin.UserID)
	var hits atomic.Int32
	reached, release := make(chan struct{}), make(chan struct{})
	webhook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if hits.Add(1) == 1 {
			close(reached)
			<-release
		}
	}))
	defer webhook.Close()
	rule := f.rule("Skewed", webhook.URL)
	f.ingest()
	slow, _ := pinnedStore(t, store, func() time.Time { return time.Now().Add(-time.Hour) })
	fast, _ := pinnedStore(t, store, func() time.Time { return time.Now().Add(time.Hour) })
	worker := func(store *Store, id string) *httpapi.AlertDeliveryWorker {
		worker, err := httpapi.NewAlertDeliveryWorker(store, nil, httpapi.AlertDeliveryWorkerOptions{WorkerID: id, LeaseTTL: time.Minute, AllowPrivateTargets: true})
		if err != nil {
			t.Fatal(err)
		}
		return worker
	}

	type outcome struct {
		processed int
		err       error
	}
	slowDone := make(chan outcome, 1)
	go func() {
		n, err := worker(slow, "slow").ProcessOnce(context.Background())
		slowDone <- outcome{n, err}
	}()
	select {
	case <-reached:
	case <-time.After(10 * time.Second):
		t.Fatal("the slow worker never reached the webhook")
	}
	n, err := worker(fast, "fast").ProcessOnce(ctx)
	fastHits := hits.Load()
	close(release)
	slowOutcome := <-slowDone
	if err != nil || n != 0 || fastHits != 1 {
		t.Fatalf("the fast worker sends nothing: processed %d, %v, webhook called %d times", n, err, fastHits)
	}
	if slowOutcome.err != nil || slowOutcome.processed != 1 {
		t.Fatalf("the slow worker records its send: %+v", slowOutcome)
	}
	if got := mustListDeliveries(t, store, control.AlertDeliveryQuery{RuleID: rule.ID}); len(got) != 1 || got[0].Status != "delivered" || got[0].Attempts != 1 {
		t.Fatalf("one delivery, sent once: %+v", got)
	}
}

// The status and owner checks exist and were validated by the migration that
// follows the one that added them.
func TestAlertDeliveryChecksAreValidated(t *testing.T) {
	db := openScratchDB(t)
	ctx := t.Context()
	if got := queryLines(t, db, `SELECT conname, convalidated FROM pg_constraint WHERE conrelid = 'alert_deliveries'::regclass AND conname IN ('alert_deliveries_status_check', 'alert_deliveries_ownership_check') ORDER BY conname`); !slices.Equal(got, []string{
		"alert_deliveries_ownership_check true", "alert_deliveries_status_check true",
	}) {
		t.Fatalf("both checks exist and are validated: %q", got)
	}
	for _, statement := range []string{
		`INSERT INTO organizations (id, name) VALUES ('org_c', 'C')`,
		`INSERT INTO alert_rules (id, organization_id, name, event_type, severity, target) VALUES ('alr_c', 'org_c', 'c', 'attack', 'high', 'https://hooks.example.test/a')`,
	} {
		if _, err := db.ExecContext(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	for i, tc := range []struct {
		status, owner  string
		known, allowed bool
	}{
		{"queued", "", true, true}, {"delivered", "", true, true}, {"failed", "", true, true}, {"cancelled", "", true, true},
		{"dispatching", "", true, false}, {"queued", "app_x", true, true}, {"queued", "", false, true}, {"queued", "app_x", false, false},
	} {
		id := fmt.Sprintf("evt_c%d", i)
		if _, err := db.ExecContext(ctx, `INSERT INTO event_ingest_outbox (id, type, application_id, environment_id, agent_id, message, occurred_at) VALUES ($1, 'attack', 'a', 'e', 'g', 'm', now())`, id); err != nil {
			t.Fatal(err)
		}
		_, err := db.ExecContext(ctx, `
			INSERT INTO alert_deliveries (id, organization_id, alert_rule_id, alert_rule_name, event_id, event_type, severity, target, status, rule_activation, rule_application_id, ownership_known)
			VALUES ($1, 'org_c', 'alr_c', 'c', $1, 'attack', 'high', 'x', $2, 1, NULLIF($3, ''), $4)`, id, tc.status, tc.owner, tc.known)
		if tc.allowed != (err == nil) {
			t.Errorf("status %q, owner %q known=%v: allowed=%v, got %v", tc.status, tc.owner, tc.known, tc.allowed, err)
		}
	}
}

// An error in last_error was recorded by an earlier version, before the
// upgrade or by a replica not yet upgraded, and can hold the whole target URL,
// so it reads as unsanitized; this version's completion records its own error
// in sanitized_last_error and empties last_error, so the next read trusts it.
func TestPostgresErrorAnEarlierVersionRecordedReadsUnsanitized(t *testing.T) {
	store, admin := openScratchStore(t)
	f := newPostgresAlertFixture(t, store, admin.UserID)
	rule := f.rule("Upgraded", "https://hooks.example.test/SECRET")
	f.ingest()
	read := func() control.AlertDelivery {
		t.Helper()
		deliveries := mustListDeliveries(t, store, control.AlertDeliveryQuery{RuleID: rule.ID})
		if len(deliveries) != 1 {
			t.Fatalf("one delivery: %+v", deliveries)
		}
		return deliveries[0]
	}
	id := read().ID
	const earlier = `Post "https://hooks.example.test/SECRET": EOF`
	if _, err := store.db.ExecContext(t.Context(), `UPDATE alert_deliveries SET attempts = 1, attempt_count = 1, last_error = $2 WHERE id = $1`, id, earlier); err != nil {
		t.Fatal(err)
	}
	if got := read(); got.LastError != earlier || got.LastErrorSanitized {
		t.Fatalf("an error recorded earlier reads as unsanitized: %q sanitized=%v", got.LastError, got.LastErrorSanitized)
	}
	const worded = "the https target hooks.example.test answered HTTP 500"
	if claimed := claimOne(t, store, "worker-a"); claimed != id {
		t.Fatalf("claimed %s, want %s", claimed, id)
	}
	if err := store.BeginAlertDispatch(t.Context(), "worker-a", id, time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CompleteAlertDelivery(t.Context(), "worker-a", id, "failed", worded, 0); err != nil {
		t.Fatal(err)
	}
	if got := read(); got.LastError != worded || !got.LastErrorSanitized {
		t.Fatalf("this version's error reads as sanitized: %q sanitized=%v", got.LastError, got.LastErrorSanitized)
	}
	if got := queryLines(t, store.db, `SELECT last_error = '', sanitized_last_error FROM alert_deliveries WHERE id = $1`, id); !slices.Equal(got, []string{"true " + worded}) {
		t.Fatalf("the earlier error is gone from last_error: %q", got)
	}
}

// postgresAlertFixture is an application with an environment and an agent,
// from which events fire alert rules.
type postgresAlertFixture struct {
	t     *testing.T
	store *Store
	actor string
	app   control.Application
	env   control.Environment
	agent control.Agent
}

func newPostgresAlertFixture(t *testing.T, store *Store, actorID string) postgresAlertFixture {
	t.Helper()
	ctx := t.Context()
	app, err := store.CreateApplication(ctx, actorID, control.Application{Name: "Race alerts"})
	if err != nil {
		t.Fatal(err)
	}
	env, err := store.CreateEnvironment(ctx, actorID, app.ID, control.Environment{Name: "prod", Kind: "production"})
	if err != nil {
		t.Fatal(err)
	}
	agent, err := store.RegisterAgent(ctx, app.ID, app.Secret, control.Agent{EnvironmentID: env.ID, Hostname: "race-1", Version: "1.0.0"})
	if err != nil {
		t.Fatal(err)
	}
	return postgresAlertFixture{t: t, store: store, actor: actorID, app: app, env: env, agent: agent}
}

func (f postgresAlertFixture) rule(name string, target string) control.AlertRule {
	f.t.Helper()
	rule, err := f.store.CreateAlertRule(f.t.Context(), f.actor, control.AlertRule{ApplicationID: f.app.ID, Name: name, Enabled: true, EventType: "attack", Severity: "high", Target: target})
	if err != nil {
		f.t.Fatal(err)
	}
	return rule
}

func (f postgresAlertFixture) ingest() {
	f.t.Helper()
	if _, err := f.store.IngestEvent(f.t.Context(), f.event()); err != nil {
		f.t.Fatal(err)
	}
}

// disableOn disables the rule through store, which may run on a connection
// of its own.
func (f postgresAlertFixture) disableOn(store *Store, ruleID string) error {
	off := false
	_, err := store.UpdateAlertRule(context.Background(), f.actor, ruleID, control.AlertRulePatch{Enabled: &off})
	return err
}

func (f postgresAlertFixture) event() control.SecurityEvent {
	return control.SecurityEvent{Type: "attack", ApplicationID: f.app.ID, EnvironmentID: f.env.ID, AgentID: f.agent.ID, Severity: "high", Message: "race"}
}

// claimOne claims as worker and expects exactly one delivery.
func claimOne(t *testing.T, store *Store, worker string) string {
	t.Helper()
	claimed, err := store.ClaimAlertDeliveries(t.Context(), worker, 10, time.Minute)
	if err != nil || len(claimed) != 1 {
		t.Fatalf("%s claims one delivery: %+v %v", worker, claimed, err)
	}
	return claimed[0].ID
}

func mustListDeliveries(t *testing.T, store *Store, query control.AlertDeliveryQuery) []control.AlertDelivery {
	t.Helper()
	deliveries, err := store.ListAlertDeliveries(t.Context(), query)
	if err != nil {
		t.Fatal(err)
	}
	return deliveries
}

// queryLines returns each row of the query as its columns joined by spaces.
func queryLines(t *testing.T, db *sql.DB, query string, args ...any) []string {
	t.Helper()
	rows, err := db.QueryContext(t.Context(), query, args...)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	columns, err := rows.Columns()
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for rows.Next() {
		values := make([]any, len(columns))
		pointers := make([]any, len(columns))
		for i := range values {
			pointers[i] = &values[i]
		}
		if err := rows.Scan(pointers...); err != nil {
			t.Fatal(err)
		}
		parts := make([]string, len(values))
		for i, value := range values {
			parts[i] = fmt.Sprint(value)
		}
		lines = append(lines, strings.Join(parts, " "))
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return lines
}

// emptyScratchDB is a fresh schema of the integration database with no
// migration run yet, dropped when the test ends.
func emptyScratchDB(t *testing.T) *sql.DB {
	t.Helper()
	dsn := os.Getenv("OHMYRASP_POSTGRES_TEST_DSN")
	if dsn == "" {
		t.Skip("set OHMYRASP_POSTGRES_TEST_DSN to run postgres integration tests")
	}
	owner, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	if err := pgtest.EnsureCitext(t.Context(), owner, migrations.PostgresMigrationLockID); err != nil {
		t.Fatalf("install citext: %v", err)
	}
	schema := fmt.Sprintf("scratch_%d", time.Now().UnixNano())
	if _, err := owner.ExecContext(t.Context(), `CREATE SCHEMA `+schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = owner.ExecContext(context.Background(), `DROP SCHEMA `+schema+` CASCADE`)
		_ = owner.Close()
	})
	db, err := sql.Open("pgx", schemaDSN(dsn, schema))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func schemaDSN(dsn string, schema string) string {
	separator := "?"
	if strings.Contains(dsn, "?") {
		separator = "&"
	}
	return dsn + separator + "search_path=" + schema + ",public"
}

// scratchDBBefore is a scratch schema as an installation that last upgraded
// before the migration named by suffix has it: every earlier migration ran, in
// its own transaction, and is recorded where the runner records it. The runner
// then upgrades it like any installation.
func scratchDBBefore(t *testing.T, suffix string) *sql.DB {
	t.Helper()
	db := emptyScratchDB(t)
	all, err := migrations.List(migrations.Postgres)
	if err != nil {
		t.Fatal(err)
	}
	upgrade := slices.IndexFunc(all, func(m migrations.Migration) bool { return strings.Contains(m.Name, suffix) })
	if upgrade < 0 {
		t.Fatalf("no migration is named like %q", suffix)
	}
	if _, err := db.ExecContext(t.Context(), `CREATE TABLE schema_migrations (
		version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at TIMESTAMPTZ NOT NULL DEFAULT now(), duration_ms BIGINT NOT NULL DEFAULT 0)`); err != nil {
		t.Fatal(err)
	}
	for _, migration := range all[:upgrade] {
		tx, err := db.BeginTx(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.ExecContext(t.Context(), migration.SQL); err != nil {
			t.Fatalf("%s: %v", migration.Name, err)
		}
		if _, err := tx.ExecContext(t.Context(), `INSERT INTO schema_migrations (version, name) VALUES ($1, $2)`, migration.Version, migration.Name); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	return db
}

// pinnedStore is a store over base's schema that runs every statement on one
// connection of its own, with its own clock, and returns that connection's
// backend PID, so a test can name the backend that waits and the one it waits
// for.
func pinnedStore(t *testing.T, base *Store, now func() time.Time) (*Store, int) {
	t.Helper()
	var schema string
	if err := base.db.QueryRowContext(t.Context(), `SELECT current_schema()`).Scan(&schema); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("pgx", schemaDSN(os.Getenv("OHMYRASP_POSTGRES_TEST_DSN"), schema))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	var pid int
	if err := db.QueryRowContext(t.Context(), `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	store := NewStore(db, now)
	store.organizationID = base.organizationID
	return store, pid
}

// heldStatements makes statements that fire a trigger wait for an advisory
// lock this test holds on a connection of its own, until it is released.
type heldStatements struct {
	db     *sql.DB
	holder *sql.Conn
	key    int64
}

// holdStatements installs the trigger: event is the part of CREATE TRIGGER
// after the trigger's name, and condition, an SQL expression the trigger
// function evaluates, picks the statements to hold.
func holdStatements(t *testing.T, db *sql.DB, event string, condition string) *heldStatements {
	t.Helper()
	ctx := t.Context()
	key := time.Now().UnixNano()%1_000_000_000 + 1_000_000
	name := fmt.Sprintf("hold_%d", key)
	for _, statement := range []string{
		fmt.Sprintf(`CREATE FUNCTION %s() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF %s THEN PERFORM pg_advisory_xact_lock(%d); END IF; RETURN NEW; END $$`, name, condition, key),
		fmt.Sprintf(`CREATE TRIGGER %s %s EXECUTE FUNCTION %s()`, name, event, name),
	} {
		if _, err := db.ExecContext(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	holder, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = holder.Close() })
	if _, err := holder.ExecContext(ctx, `SELECT pg_advisory_lock($1)`, key); err != nil {
		t.Fatal(err)
	}
	return &heldStatements{db: db, holder: holder, key: key}
}

// waitUntilHeld waits until backend pid waits for this hold's lock, named by
// its whole identity: database, both halves of the key, and the session-level
// kind of a single bigint key.
func (h *heldStatements) waitUntilHeld(t *testing.T, pid int, finished <-chan error) {
	t.Helper()
	waitForPostgres(t, h.db, fmt.Sprintf("backend %d to wait for advisory lock %d", pid, h.key), finished, `
		SELECT EXISTS (SELECT 1 FROM pg_locks
			WHERE locktype = 'advisory' AND database = (SELECT oid FROM pg_database WHERE datname = current_database())
				AND classid = ($2::bigint >> 32)::oid AND objid = ($2::bigint & 4294967295)::oid AND objsubid = 1
				AND pid = $1 AND NOT granted)`, pid, h.key)
}

func (h *heldStatements) release(t *testing.T) {
	t.Helper()
	if _, err := h.holder.ExecContext(t.Context(), `SELECT pg_advisory_unlock($1)`, h.key); err != nil {
		t.Fatal(err)
	}
}

// waitUntilBlocked waits until backend waiter is blocked by backend holder.
func waitUntilBlocked(t *testing.T, db *sql.DB, waiter int, holder int, finished <-chan error) {
	t.Helper()
	waitForPostgres(t, db, fmt.Sprintf("backend %d to be blocked by backend %d", waiter, holder), finished,
		`SELECT $2::int = ANY (pg_blocking_pids($1))`, waiter, holder)
}

// waitForPostgres polls until the query returns true, or fails once the
// operation the test waits for has finished instead (it did not block) or ten
// seconds passed.
func waitForPostgres(t *testing.T, db interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, what string, finished <-chan error, query string, args ...any) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		var ok bool
		if err := db.QueryRowContext(t.Context(), query, args...).Scan(&ok); err != nil {
			t.Fatal(err)
		}
		if ok {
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
