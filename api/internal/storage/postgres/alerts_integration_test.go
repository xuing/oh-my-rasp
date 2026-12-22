package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/alerting"
	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/control/storetest"
	"github.com/ohmyrasp/control-plane/internal/storage/migrations"
	"github.com/ohmyrasp/control-plane/internal/storage/pgtest"
	"github.com/ohmyrasp/control-plane/internal/tenancy"
	"github.com/ohmyrasp/control-plane/internal/testenv"
)

// Rules saved before conditions and targets were validated come back as
// stored, never fire, and can still be renamed without being repaired.
func TestPostgresLegacyAlertRulesAreReadAndEditedAsStored(t *testing.T) {
	store, admin := openScratchStore(t)
	ctx := t.Context()
	app, err := store.CreateApplication(admin.In(ctx), control.Application{Name: "Legacy alerts " + control.NewID("app")})
	if err != nil {
		t.Fatal(err)
	}
	env, err := store.CreateEnvironment(admin.In(ctx), app.ID, control.Environment{Name: "prod", Kind: "production"})
	if err != nil {
		t.Fatal(err)
	}
	agent, err := storetest.RegisterAgent(ctx, store, app.ID, app.Secret, control.Agent{EnvironmentID: env.ID, Hostname: "legacy-1", Version: "1.0.0"})
	if err != nil {
		t.Fatal(err)
	}
	id := control.NewID("alr")
	if _, err := store.db.ExecContext(ctx, `
		INSERT INTO alert_rules (id, application_id, name, enabled, event_type, severity, condition, target)
		VALUES ($1, $2, 'Legacy', true, 'attack', 'high', 'colour == red', 'security-operations')
	`, id, app.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.IngestEvent(storetest.AsAgentOf(t, store, app), control.SecurityEvent{Type: "attack", ApplicationID: app.ID, EnvironmentID: env.ID, AgentID: agent.ID, Severity: "high", Message: "probe"}); err != nil {
		t.Fatal(err)
	}
	if got := mustListDeliveries(t, store, control.AlertDeliveryQuery{RuleID: id}); len(got) != 0 {
		t.Fatalf("a rule with an unreadable condition never fires: %v", got)
	}
	name := "Legacy, renamed"
	updated, err := store.UpdateAlertRule(admin.In(ctx), id, control.AlertRulePatch{ExpectedRevision: 1, Name: &name})
	if err != nil || updated.Condition != "colour == red" || updated.Target != "security-operations" {
		t.Fatalf("a patch that leaves condition and target out keeps them: %#v %v", updated, err)
	}
	if _, err := control.ParseAlertConditions(updated.Condition, updated.LegacyCondition); err == nil {
		t.Fatal("the stored condition is still unreadable")
	}
	badTarget := "security-operations"
	if _, err := store.UpdateAlertRule(admin.In(ctx), id, control.AlertRulePatch{ExpectedRevision: updated.Revision, Target: &badTarget}); !errors.Is(err, control.ErrInvalid) {
		t.Fatalf("a submitted target is validated: %v", err)
	}
}

// The real migration runner upgrades a schema filled the way installations
// have it: placeholder rules are disabled, every disabled rule's activation
// ends and what it queued is cancelled, every existing delivery counts as
// queued in the first activation by an owner nobody recorded, and every other
// row stays exactly as it was. A rule moved to an application before the
// upgrade does not lend that application its installation-wide history.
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
			CASE WHEN ownership_known THEN 'owner=' || COALESCE(rule_application_id, 'installation') ELSE 'owner=unknown' END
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
			t.Errorf("history of a rule moved before the upgrade stays installation-wide: %s owner %q target %q", delivery.ID, delivery.RuleApplicationID, delivery.Target)
		}
	}
	slices.Sort(moved)
	if want := []string{"alr_moved_delivered", "alr_moved_failed", "alr_moved_fresh", "alr_moved_held"}; !slices.Equal(moved, want) {
		t.Errorf("the moved rule lists all of its history: %q, want %q", moved, want)
	}
	if _, err := store.IngestEvent(asAgentOfApplication(t, db, "app_a"), control.SecurityEvent{Type: "attack", ApplicationID: "app_a", EnvironmentID: "env", AgentID: "agt", Severity: "high", Message: "after"}); err != nil {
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
	exec(`INSERT INTO alert_rules (id, name, enabled, event_type, severity, condition, target)
		VALUES ('alr_replica', 'alr_replica', true, 'attack', 'high', $1, 'https://hooks.example.test/notify')`, `v2:hook equals "sql"`)

	store := NewStore(db, time.Now)
	if _, err := store.IngestEvent(asAgentOfApplication(t, db, "app_a"), control.SecurityEvent{Type: "attack", ApplicationID: "app_a", EnvironmentID: "env", AgentID: "agt", Hook: "sql", Severity: "high", Message: "after"}); err != nil {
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

// Installations could move a rule to another application before deliveries
// recorded their rule's owner, so a delivery of a live application can belong
// to a rule whose application is now deleted. That rule is gone with its
// application, so the delivery is not sent: a send claimed before the delete
// is refused, and the next claim cancels instead of claiming.
func TestPostgresDeliveryOfARuleWhoseApplicationWasDeletedIsNotSent(t *testing.T) {
	store, admin := openScratchStore(t)
	ctx := t.Context()
	f := newPostgresAlertFixture(t, store, admin)
	owner, err := store.CreateApplication(admin.In(ctx), control.Application{Name: "Later owner"})
	if err != nil {
		t.Fatal(err)
	}
	rule, err := store.CreateAlertRule(admin.In(ctx), control.AlertRule{Name: "Moved", Enabled: true, EventType: "attack", Severity: "high", Target: "https://hooks.example.test/moved"})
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
	if err := store.DeleteApplication(admin.In(ctx), owner.ID); err != nil {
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

// Two workers whose clocks are two hours apart share one delivery. The slow
// one claims it and is still sending; to the fast one's clock that lease
// ran out long ago, but leases are kept on the database's clock, so the fast
// worker finds nothing to send and the webhook is called once.
func TestPostgresWorkersWhoseClocksDisagreeCannotBothSend(t *testing.T) {
	store, admin := openScratchStore(t)
	ctx := t.Context()
	f := newPostgresAlertFixture(t, store, admin)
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
	worker := func(store *Store, id string) *alerting.Worker {
		worker, err := alerting.NewWorker(store, nil, alerting.Options{WorkerID: id, LeaseTTL: time.Minute, AllowPrivateTargets: true})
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
	if _, err := db.ExecContext(ctx, `INSERT INTO alert_rules (id, name, event_type, severity, target) VALUES ('alr_c', 'c', 'attack', 'high', 'https://hooks.example.test/a')`); err != nil {
		t.Fatal(err)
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
			INSERT INTO alert_deliveries (id, alert_rule_id, alert_rule_name, event_id, event_type, severity, target, status, rule_activation, rule_application_id, ownership_known)
			VALUES ($1, 'alr_c', 'c', $1, 'attack', 'high', 'x', $2, 1, NULLIF($3, ''), $4)`, id, tc.status, tc.owner, tc.known)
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
	f := newPostgresAlertFixture(t, store, admin)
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
	actor storetest.Actor
	app   control.Application
	env   control.Environment
	agent control.Agent
}

func newPostgresAlertFixture(t *testing.T, store *Store, actor storetest.Actor) postgresAlertFixture {
	t.Helper()
	ctx := t.Context()
	app, err := store.CreateApplication(actor.In(ctx), control.Application{Name: "Race alerts"})
	if err != nil {
		t.Fatal(err)
	}
	env, err := store.CreateEnvironment(actor.In(ctx), app.ID, control.Environment{Name: "prod", Kind: "production"})
	if err != nil {
		t.Fatal(err)
	}
	agent, err := storetest.RegisterAgent(ctx, store, app.ID, app.Secret, control.Agent{EnvironmentID: env.ID, Hostname: "race-1", Version: "1.0.0"})
	if err != nil {
		t.Fatal(err)
	}
	return postgresAlertFixture{t: t, store: store, actor: actor, app: app, env: env, agent: agent}
}

func (f postgresAlertFixture) rule(name string, target string) control.AlertRule {
	f.t.Helper()
	rule, err := f.store.CreateAlertRule(f.actor.In(f.t.Context()), control.AlertRule{ApplicationID: f.app.ID, Name: name, Enabled: true, EventType: "attack", Severity: "high", Target: target})
	if err != nil {
		f.t.Fatal(err)
	}
	return rule
}

func (f postgresAlertFixture) ingest() {
	f.t.Helper()
	if _, err := f.store.IngestEvent(storetest.AsAgentOf(f.t, f.store, f.app), f.event()); err != nil {
		f.t.Fatal(err)
	}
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

// mustListDeliveries lists the deliveries the query selects among every
// application's.
func mustListDeliveries(t *testing.T, store *Store, query control.AlertDeliveryQuery) []control.AlertDelivery {
	t.Helper()
	query.Scope = tenancy.All()
	deliveries, err := store.ListAlertDeliveries(t.Context(), query)
	if err != nil {
		t.Fatal(err)
	}
	return deliveries
}

// asAgentOfApplication is the context of a request of an agent of an
// application a test inserted with a secret nobody knows: the credential the
// edge would have checked, at the application's current secret version.
func asAgentOfApplication(t *testing.T, db *sql.DB, appID string) context.Context {
	t.Helper()
	credential := control.AgentCredential{ApplicationID: appID}
	if err := db.QueryRowContext(t.Context(), `SELECT secret_version FROM applications WHERE id = $1`, appID).Scan(&credential.SecretVersion); err != nil {
		t.Fatal(err)
	}
	return storetest.AsAgent(t.Context(), credential)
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
	dsn := testenv.Require(t, testenv.PostgresDSN)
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
	return NewStore(db, now), pid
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

// alertHarness is the store under test, the administrator who acts on it, and a
// way to move the store's clock, so leases and retry delays run out without
// the test waiting for them.
type alertHarness struct {
	Store control.Store
	Admin storetest.Actor
	// Elapse lets d pass for every lease and retry delay the store holds.
	Elapse func(t *testing.T, d time.Duration)
	// StoredDeliveries counts the deliveries the store holds for the
	// application, those no read shows included.
	StoredDeliveries func(t *testing.T, applicationID string) int
	// StoreEarlierRule stores an enabled rule as an earlier version did, its
	// condition unchecked, and returns its ID.
	StoreEarlierRule func(t *testing.T, rule control.AlertRule) string
}

// TestPostgresStoreAlertRulesAndDeliveries runs each alert rule and delivery
// scenario on a store of its own. Leases and retry delays are kept on the
// database's clock, so time passes for them when the test moves them back; the
// store's own clock only orders what the test creates.
func TestPostgresStoreAlertRulesAndDeliveries(t *testing.T) {
	for name, check := range map[string]func(*testing.T, alertHarness){
		"rules of a deleted application are absent":                 alertRulesOfDeletedApplicationsAreAbsent,
		"deleting a rule keeps its history":                         alertRuleDeleteKeepsHistory,
		"an earlier version's condition stays legacy":               alertConditionOfAnEarlierVersionStaysLegacy,
		"disabling a rule cancels queued deliveries":                disablingAnAlertRuleCancelsQueuedDeliveries,
		"deliveries filter and page":                                alertDeliveriesFilterAndPage,
		"installation rules are read-only to scoped callers":        alertRulesOfTheInstallationAreReadOnlyToScopedCallers,
		"the contract's event types and severities are saved":       alertRulesStoreWhatTheContractAllows,
		"a rule changed before ingest queues nothing":               alertRuleChangedBeforeIngestQueuesNothing,
		"the last delivery shows only what the caller sees":         alertLastDeliveryShowsOnlyWhatTheCallerMaySee,
		"an ingest after its application's delete queues nothing":   alertIngestAfterItsApplicationWasDeletedQueuesNothing,
		"a send claimed before its application's delete is refused": alertSendClaimedBeforeItsApplicationWasDeletedIsRefused,
		"a claim hands out the oldest first":                        alertClaimHandsOutTheOldestFirst,
		"a completion records the worker's error as sanitized":      alertCompletionRecordsTheWorkersErrorAsSanitized,
		"cleaning one application keeps another's deliveries":       alertCleanupOfOneApplicationKeepsAnothersDeliveries,
		"a send in flight when its application is deleted finishes": alertSendInFlightWhenItsApplicationIsDeletedFinishes,
		"a purged event's deliveries go with it":                    alertDeliveriesGoWithTheirPurgedEvent,

		"dispatch refuses what cancellation took":                        alertDispatchRefusesWhatCancellationTook,
		"a claim holds until its lease runs out":                         alertClaimHoldsUntilItsLeaseRunsOut,
		"dispatch extends the lease over the send":                       alertDispatchExtendsTheLeaseOverTheSend,
		"a retry waits on the store's clock":                             alertRetryWaitsOnTheStoreClock,
		"a send that fails after its activation ended is cancelled":      alertSendThatFailsAfterItsActivationEndedIsCancelled,
		"a worker failure after a disable ends cancelled":                alertWorkerFailureAfterADisableEndsCancelled,
		"a send lost during a disable is not repeated after re-enabling": alertSendLostDuringADisableIsNotRepeatedAfterReenabling,
		"the worker never sends what was cancelled while it was sending": alertCancelledDeliveryIsNeverSent,
		"deliveries are copied out of the store":                         alertDeliveriesAreCopiedOutOfTheStore,
	} {
		t.Run(name, func(t *testing.T) {
			store, admin := openScratchStore(t)
			store.now = newTickingClock().Now
			check(t, alertHarness{Store: store, Admin: admin, Elapse: func(t *testing.T, d time.Duration) {
				t.Helper()
				if _, err := store.db.ExecContext(t.Context(), `
					UPDATE alert_deliveries
					SET lease_until = lease_until - $1::bigint * interval '1 microsecond',
						next_attempt_at = next_attempt_at - $1::bigint * interval '1 microsecond',
						dispatching_at = dispatching_at - $1::bigint * interval '1 microsecond'
				`, d.Microseconds()); err != nil {
					t.Fatal(err)
				}
			}, StoredDeliveries: func(t *testing.T, applicationID string) int {
				t.Helper()
				var stored int
				if err := store.db.QueryRowContext(t.Context(), `SELECT count(*) FROM alert_deliveries WHERE application_id = $1`, applicationID).Scan(&stored); err != nil {
					t.Fatal(err)
				}
				return stored
			}, StoreEarlierRule: func(t *testing.T, rule control.AlertRule) string {
				t.Helper()
				// An earlier version does not know legacy_condition, so its
				// rules take the column's default.
				id := control.NewID("alr")
				if _, err := store.db.ExecContext(t.Context(), `
					INSERT INTO alert_rules (id, application_id, name, enabled, event_type, severity, condition, target)
					VALUES ($1, NULLIF($2, ''), $3, true, $4, $5, $6, $7)
				`, id, rule.ApplicationID, rule.Name, rule.EventType, rule.Severity, rule.Condition, rule.Target); err != nil {
					t.Fatal(err)
				}
				return id
			}})
		})
	}
}

// alertFixture is an application with an environment and an agent, from which
// events fire alert rules.
type alertFixture struct {
	t     *testing.T
	store control.Store
	actor storetest.Actor
	app   control.Application
	env   control.Environment
	agent control.Agent
}

func newAlertFixture(t *testing.T, h alertHarness) alertFixture {
	t.Helper()
	store, admin := h.Store, h.Admin
	ctx := t.Context()
	app, err := store.CreateApplication(admin.In(ctx), control.Application{Name: "Alerts " + control.NewID("app")})
	if err != nil {
		t.Fatalf("create application: %v", err)
	}
	env, err := store.CreateEnvironment(admin.In(ctx), app.ID, control.Environment{Name: "staging", Kind: "staging"})
	if err != nil {
		t.Fatalf("create environment: %v", err)
	}
	agent, err := storetest.RegisterAgent(ctx, store, app.ID, app.Secret, control.Agent{EnvironmentID: env.ID, Hostname: "alerts-1", Version: "1.0.0"})
	if err != nil {
		t.Fatalf("register agent: %v", err)
	}
	return alertFixture{t: t, store: store, actor: admin, app: app, env: env, agent: agent}
}

func (f alertFixture) rule(applicationID string, name string, condition string) control.AlertRule {
	f.t.Helper()
	rule, err := f.store.CreateAlertRule(f.actor.In(f.t.Context()), control.AlertRule{
		ApplicationID: applicationID, Name: name, Enabled: true, EventType: "attack", Severity: "high",
		Condition: condition, Target: "https://hooks.example.test/" + control.NewID("hook"),
	})
	if err != nil {
		f.t.Fatalf("create rule %q: %v", name, err)
	}
	return rule
}

func (f alertFixture) fire(severity string) { f.fireHook("sql", severity) }

// fireHook ingests one attack event. The store's clock ticks at every
// reading, so deliveries of successive events are created in order, which the
// claim order and "newest first" lists rely on.
func (f alertFixture) fireHook(hook string, severity string) {
	f.t.Helper()
	if _, err := f.store.IngestEvent(storetest.AsAgentOf(f.t, f.store, f.app), f.event(hook, severity)); err != nil {
		f.t.Fatalf("ingest event: %v", err)
	}
}

// fireBatch ingests one attack event through the batch endpoint's path.
func (f alertFixture) fireBatch(hook string, severity string) {
	f.t.Helper()
	event := f.event(hook, severity)
	event.ID = control.NewID("client")
	if result, err := f.store.IngestEventsBatch(storetest.AsAgentOf(f.t, f.store, f.app), []control.SecurityEvent{event}); err != nil || result.Accepted != 1 {
		f.t.Fatalf("ingest batch: %+v %v", result, err)
	}
}

func (f alertFixture) event(hook string, severity string) control.SecurityEvent {
	return control.SecurityEvent{Type: "attack", ApplicationID: f.app.ID, EnvironmentID: f.env.ID, AgentID: f.agent.ID, Hook: hook, Severity: severity, Message: "probe"}
}

func (f alertFixture) disable(ruleID string) {
	f.t.Helper()
	disabled := false
	if _, err := updateRule(f.actor.In(f.t.Context()), f.store, ruleID, control.AlertRulePatch{Enabled: &disabled}); err != nil {
		f.t.Fatalf("disable rule: %v", err)
	}
}

func (f alertFixture) enable(ruleID string) {
	f.t.Helper()
	enabled := true
	if _, err := updateRule(f.actor.In(f.t.Context()), f.store, ruleID, control.AlertRulePatch{Enabled: &enabled}); err != nil {
		f.t.Fatalf("enable rule: %v", err)
	}
}

func (f alertFixture) delivery(ruleID string) control.AlertDelivery {
	f.t.Helper()
	deliveries := f.deliveries(control.AlertDeliveryQuery{RuleID: ruleID})
	if len(deliveries) != 1 {
		f.t.Fatalf("expected one delivery of rule %s, got %s", ruleID, brief(deliveries))
	}
	return deliveries[0]
}

// deliveries lists the deliveries the query selects among every application's.
func (f alertFixture) deliveries(query control.AlertDeliveryQuery) []control.AlertDelivery {
	f.t.Helper()
	query.Scope = tenancy.All()
	deliveries, err := f.store.ListAlertDeliveries(f.t.Context(), query)
	if err != nil {
		f.t.Fatalf("list deliveries: %v", err)
	}
	return deliveries
}

// brief renders deliveries for failure messages: the shared integration
// database holds other tests' deliveries, and a full dump buries the point.
func brief(deliveries []control.AlertDelivery) string {
	parts := make([]string, len(deliveries))
	for i, d := range deliveries {
		parts[i] = d.AlertRuleName + "/" + d.Status + "/" + d.AlertRuleID
	}
	return "[" + strings.Join(parts, " ") + "]"
}

// markDelivered sends a delivery the way the worker does: claim, begin the
// send, then complete it.
func markDelivered(t *testing.T, store control.Store, deliveryID string) {
	t.Helper()
	for _, claimed := range mustClaim(t, store) {
		if claimed.ID == deliveryID {
			begin(t, store, "storetest", deliveryID)
			if _, err := store.CompleteAlertDelivery(t.Context(), "storetest", deliveryID, "delivered", "", 0); err != nil {
				t.Fatalf("complete: %v", err)
			}
			return
		}
	}
	t.Fatalf("delivery %s was not claimable", deliveryID)
}

// begin begins a send the worker claimed, with a minute to finish it.
func begin(t *testing.T, store control.Store, worker string, deliveryID string) {
	t.Helper()
	if err := store.BeginAlertDispatch(t.Context(), worker, deliveryID, time.Minute); err != nil {
		t.Fatalf("%s begins sending %s: %v", worker, deliveryID, err)
	}
}

// claimAs claims every claimable delivery for one worker, the way a worker's
// tick does.
func claimAs(t *testing.T, store control.Store, worker string, leaseTTL time.Duration) map[string]control.AlertDelivery {
	t.Helper()
	claimed, err := store.ClaimAlertDeliveries(t.Context(), worker, 500, leaseTTL)
	if err != nil {
		t.Fatalf("claim as %s: %v", worker, err)
	}
	byID := map[string]control.AlertDelivery{}
	for _, delivery := range claimed {
		byID[delivery.ID] = delivery
	}
	return byID
}

func mustClaim(t *testing.T, store control.Store) []control.AlertDelivery {
	t.Helper()
	claimed, err := store.ClaimAlertDeliveries(t.Context(), "storetest", 500, time.Minute)
	if err != nil {
		t.Fatalf("claim: %v", err)
	}
	return claimed
}

// updateRule edits the rule as the caller of ctx, prepared against the revision
// the caller reads now.
func updateRule(ctx context.Context, store control.Store, ruleID string, patch control.AlertRulePatch) (control.AlertRule, error) {
	if current, err := store.GetAlertRule(ctx, ruleID); err == nil {
		patch.ExpectedRevision = current.Revision
	}
	return store.UpdateAlertRule(ctx, ruleID, patch)
}

func ruleIDs(rules []control.AlertRule) []string {
	ids := make([]string, len(rules))
	for i, rule := range rules {
		ids[i] = rule.ID
	}
	return ids
}

// alertRulesOfDeletedApplicationsAreAbsent checks that rules and deliveries
// owned by a deleted application drop out of every read, while the
// installation's own rules stay.
func alertRulesOfDeletedApplicationsAreAbsent(t *testing.T, h alertHarness) {
	t.Helper()
	store, admin := h.Store, h.Admin
	ctx := admin.In(t.Context())
	f := newAlertFixture(t, h)
	appRule := f.rule(f.app.ID, "App rule", "true")
	installationRule := f.rule("", "Org rule", "true")
	f.fire("high")
	if len(f.deliveries(control.AlertDeliveryQuery{RuleID: appRule.ID})) != 1 || len(f.deliveries(control.AlertDeliveryQuery{RuleID: installationRule.ID, ApplicationID: f.app.ID})) != 1 {
		t.Fatalf("expected both rules to fire before the delete")
	}
	if err := store.DeleteApplication(admin.In(ctx), f.app.ID); err != nil {
		t.Fatalf("delete application: %v", err)
	}
	rules, err := store.ListAlertRules(ctx, control.AlertRuleQuery{Scope: tenancy.All()})
	if err != nil {
		t.Fatalf("list rules: %v", err)
	}
	if slices.Contains(ruleIDs(rules), appRule.ID) || !slices.Contains(ruleIDs(rules), installationRule.ID) {
		t.Fatalf("expected only the installation rule among %v", ruleIDs(rules))
	}
	if _, err := store.GetAlertRule(ctx, appRule.ID); !errors.Is(err, control.ErrNotFound) {
		t.Fatalf("expected the deleted application's rule to be missing, got %v", err)
	}
	if _, err := store.GetAlertRule(ctx, installationRule.ID); err != nil {
		t.Fatalf("installation rule must remain: %v", err)
	}
	for _, delivery := range f.deliveries(control.AlertDeliveryQuery{}) {
		if delivery.ApplicationID == f.app.ID {
			t.Fatalf("the unfiltered list still holds a delivery of the deleted application: %s", brief([]control.AlertDelivery{delivery}))
		}
	}
	for _, query := range []control.AlertDeliveryQuery{{ApplicationID: f.app.ID}, {RuleID: appRule.ID}} {
		if got := f.deliveries(query); len(got) != 0 {
			t.Fatalf("expected no deliveries of the deleted application for %+v, got %s", query, brief(got))
		}
	}
	if claimed := mustClaim(t, store); len(claimed) != 0 {
		t.Fatalf("nothing of a deleted application is sent: %s", brief(claimed))
	}
}

// alertConditionOfAnEarlierVersionStaysLegacy checks that a condition reads
// as the version that stored it wrote it. A rule an earlier version stored
// reads its condition as legacy text through every read and every patch that
// leaves the condition alone, so text that only looks like today's form never
// fires; a condition patched by this version is this version's.
func alertConditionOfAnEarlierVersionStaysLegacy(t *testing.T, h alertHarness) {
	t.Helper()
	ctx := h.Admin.In(t.Context())
	f := newAlertFixture(t, h)
	const looksCurrent = `v2:hook equals "sql"`
	rule := func(name string, condition string) control.AlertRule {
		return control.AlertRule{ApplicationID: f.app.ID, Name: name, Enabled: true, EventType: "attack", Severity: "high", Condition: condition, Target: "https://hooks.example.test/notify"}
	}
	earlier := h.StoreEarlierRule(t, rule("earlier, looks current", looksCurrent))
	h.StoreEarlierRule(t, rule("earlier, legacy", "hook == sql"))
	// A rule this version creates is its own, whatever the caller says.
	current := rule("current", looksCurrent)
	current.LegacyCondition = true
	if _, err := h.Store.CreateAlertRule(h.Admin.In(ctx), current); err != nil {
		t.Fatal(err)
	}
	check := func(when string, wantFired map[string]int, wantLegacy map[string]bool) {
		t.Helper()
		f.fireHook("sql", "high")
		listed, err := h.Store.ListAlertRules(ctx, control.AlertRuleQuery{Scope: tenancy.All(), ApplicationID: f.app.ID})
		if err != nil {
			t.Fatal(err)
		}
		for _, rule := range listed {
			got, err := h.Store.GetAlertRule(ctx, rule.ID)
			if err != nil || got.LegacyCondition != rule.LegacyCondition || rule.LegacyCondition != wantLegacy[rule.Name] {
				t.Errorf("%s: %s is listed legacy=%v and read legacy=%v, want %v (%v)", when, rule.Name, rule.LegacyCondition, got.LegacyCondition, wantLegacy[rule.Name], err)
			}
			if fired := len(f.deliveries(control.AlertDeliveryQuery{RuleID: rule.ID})); fired != wantFired[rule.Name] {
				t.Errorf("%s: %s fired %d times, want %d", when, rule.Name, fired, wantFired[rule.Name])
			}
		}
	}
	check("as stored", map[string]int{"earlier, looks current": 0, "earlier, legacy": 1, "current": 1},
		map[string]bool{"earlier, looks current": true, "earlier, legacy": true, "current": false})

	renamed := "earlier, renamed"
	if _, err := updateRule(h.Admin.In(ctx), h.Store, earlier, control.AlertRulePatch{Name: &renamed}); err != nil {
		t.Fatal(err)
	}
	check("after a rename", map[string]int{renamed: 0, "earlier, legacy": 2, "current": 2},
		map[string]bool{renamed: true, "earlier, legacy": true, "current": false})

	condition := looksCurrent
	if _, err := updateRule(h.Admin.In(ctx), h.Store, earlier, control.AlertRulePatch{Condition: &condition}); err != nil {
		t.Fatal(err)
	}
	check("after this version wrote the condition", map[string]int{renamed: 1, "earlier, legacy": 3, "current": 3},
		map[string]bool{renamed: false, "earlier, legacy": true, "current": false})
}

// alertRuleDeleteKeepsHistory checks that deleting a rule hides it, stops it
// firing, cancels what was queued and leaves past deliveries listed under the
// rule's name.
func alertRuleDeleteKeepsHistory(t *testing.T, h alertHarness) {
	t.Helper()
	store, admin := h.Store, h.Admin
	ctx := admin.In(t.Context())
	f := newAlertFixture(t, h)
	rule := f.rule(f.app.ID, "Doomed", "true")
	f.fire("high")
	f.fire("high")
	sent := f.deliveries(control.AlertDeliveryQuery{RuleID: rule.ID})[0]
	markDelivered(t, store, sent.ID)
	if err := store.DeleteAlertRule(admin.In(ctx), rule.ID); err != nil {
		t.Fatalf("delete rule: %v", err)
	}
	if err := store.DeleteAlertRule(admin.In(ctx), rule.ID); !errors.Is(err, control.ErrNotFound) {
		t.Fatalf("deleting twice must answer not found, got %v", err)
	}
	if _, err := store.GetAlertRule(ctx, rule.ID); !errors.Is(err, control.ErrNotFound) {
		t.Fatalf("expected a deleted rule to be missing, got %v", err)
	}
	if rules, _ := store.ListAlertRules(ctx, control.AlertRuleQuery{Scope: tenancy.All()}); slices.Contains(ruleIDs(rules), rule.ID) {
		t.Fatalf("a deleted rule is still listed")
	}
	if owners, _ := store.ResourceOwners(ctx, control.ResourceAlertRule, []string{rule.ID}); len(owners) != 0 {
		t.Fatalf("a deleted rule must not resolve for authorization, got %v", owners)
	}
	f.fire("high")
	history := f.deliveries(control.AlertDeliveryQuery{RuleID: rule.ID})
	if len(history) != 2 {
		t.Fatalf("a deleted rule must not fire again, and its history stays: %s", brief(history))
	}
	if listed := f.deliveries(control.AlertDeliveryQuery{ApplicationID: f.app.ID}); !slices.ContainsFunc(listed, func(d control.AlertDelivery) bool { return d.ID == sent.ID }) {
		t.Fatalf("history must also list without a rule filter")
	}
	statuses := map[string]control.AlertDelivery{}
	for _, delivery := range history {
		if delivery.AlertRuleID != "" || delivery.AlertRuleName != "Doomed" || delivery.Target != rule.Target {
			t.Fatalf("history must name the rule but not link it: %s", brief(history))
		}
		statuses[delivery.Status] = delivery
	}
	if statuses["delivered"].ID != sent.ID {
		t.Fatalf("the delivered one must stay delivered: %s", brief(history))
	}
	if cancelled := statuses["cancelled"]; cancelled.ID == "" || cancelled.LastError != "" {
		t.Fatalf("the queued one must be cancelled, without an English reason: %s", brief(history))
	}
	for _, delivery := range f.deliveries(control.AlertDeliveryQuery{ApplicationID: f.app.ID}) {
		if delivery.RuleApplicationID != f.app.ID {
			t.Fatalf("a delivery names the application of the rule that owns it, deleted rule included: %#v", delivery)
		}
	}
	for _, claimed := range mustClaim(t, store) {
		if claimed.AlertRuleName == "Doomed" {
			t.Fatalf("nothing of the deleted rule may be left to send")
		}
	}
}

// disablingAnAlertRuleCancelsQueuedDeliveries checks that a disabled rule's
// queued deliveries fail with a reason and the rule stays quiet afterwards.
func disablingAnAlertRuleCancelsQueuedDeliveries(t *testing.T, h alertHarness) {
	t.Helper()
	store, admin := h.Store, h.Admin
	ctx := admin.In(t.Context())
	f := newAlertFixture(t, h)
	rule := f.rule(f.app.ID, "Pausable", "true")
	other := f.rule(f.app.ID, "Unrelated", "true")
	f.fire("high")
	disabled := false
	updated, err := updateRule(admin.In(ctx), store, rule.ID, control.AlertRulePatch{Enabled: &disabled})
	if err != nil || updated.Enabled {
		t.Fatalf("disable: %#v %v", updated, err)
	}
	if updated.LastDelivery == nil || updated.LastDelivery.Status != "cancelled" {
		t.Fatalf("the rule's last delivery must show the cancellation: %#v", updated.LastDelivery)
	}
	f.fire("high")
	for _, delivery := range f.deliveries(control.AlertDeliveryQuery{ApplicationID: f.app.ID}) {
		switch delivery.AlertRuleID {
		case rule.ID:
			if delivery.Status != "cancelled" || delivery.LastError != "" {
				t.Fatalf("expected a cancelled delivery, got %#v", delivery)
			}
		case other.ID:
			if delivery.Status != "queued" {
				t.Fatalf("another rule's deliveries must stay queued, got %#v", delivery)
			}
		}
	}
	if got := f.deliveries(control.AlertDeliveryQuery{RuleID: rule.ID}); len(got) != 1 {
		t.Fatalf("a disabled rule must not fire: %s", brief(got))
	}
	enabled := true
	if _, err := updateRule(admin.In(ctx), store, rule.ID, control.AlertRulePatch{Enabled: &enabled}); err != nil {
		t.Fatalf("enable: %v", err)
	}
	if got := f.deliveries(control.AlertDeliveryQuery{RuleID: rule.ID, Status: "queued"}); len(got) != 0 {
		t.Fatalf("enabling must not revive cancelled deliveries: %s", brief(got))
	}
	if got := f.deliveries(control.AlertDeliveryQuery{RuleID: rule.ID, Status: "cancelled"}); len(got) != 1 {
		t.Fatalf("the status filter finds cancelled deliveries: %s", brief(got))
	}
}

// alertDeliveriesFilterAndPage checks the filters and the keyset paging of
// the delivery list.
func alertDeliveriesFilterAndPage(t *testing.T, h alertHarness) {
	t.Helper()
	store := h.Store
	f := newAlertFixture(t, h)
	first := f.rule(f.app.ID, "First", "true")
	second := f.rule(f.app.ID, "Second", "severity == critical")
	for i := 0; i < 3; i++ {
		f.fire("critical")
	}
	f.fire("low")
	all := f.deliveries(control.AlertDeliveryQuery{ApplicationID: f.app.ID})
	if got := len(f.deliveries(control.AlertDeliveryQuery{RuleID: first.ID})) + len(f.deliveries(control.AlertDeliveryQuery{RuleID: second.ID})); got != 7 {
		t.Fatalf("expected 7 deliveries (3 critical for both rules, 1 low for one), got %d", got)
	}
	for i := 1; i < len(all); i++ {
		if all[i-1].CreatedAt.Before(all[i].CreatedAt) {
			t.Fatalf("deliveries must be newest first: %#v", all)
		}
	}
	if got := f.deliveries(control.AlertDeliveryQuery{RuleID: second.ID}); len(got) != 3 {
		t.Fatalf("rule filter: expected 3, got %d", len(got))
	}
	sent := f.deliveries(control.AlertDeliveryQuery{RuleID: first.ID})[0]
	markDelivered(t, store, sent.ID)
	if got := f.deliveries(control.AlertDeliveryQuery{ApplicationID: f.app.ID, Status: "delivered"}); len(got) != 1 || got[0].ID != sent.ID {
		t.Fatalf("status filter: %s", brief(got))
	}
	if got := f.deliveries(control.AlertDeliveryQuery{RuleID: first.ID, Status: "queued"}); len(got) != 3 {
		t.Fatalf("rule and status filters: %s", brief(got))
	}
	if got, err := f.store.ListAlertDeliveries(t.Context(), control.AlertDeliveryQuery{Scope: tenancy.Only("app_elsewhere")}); err != nil || len(got) != 0 {
		t.Fatalf("scope must hide other applications' deliveries: %s", brief(got))
	}

	var paged []string
	query := control.AlertDeliveryQuery{ApplicationID: f.app.ID, Limit: 3}
	for pages := 0; pages < 100; pages++ {
		page := f.deliveries(query)
		for _, delivery := range page {
			paged = append(paged, delivery.ID)
		}
		if len(page) < query.Limit {
			break
		}
		last := page[len(page)-1]
		query.After = &control.AlertDeliveryPosition{CreatedAt: last.CreatedAt, ID: last.ID}
	}
	want := make([]string, len(all))
	for i, delivery := range all {
		want[i] = delivery.ID
	}
	if strings.Join(paged, ",") != strings.Join(want, ",") {
		t.Fatalf("paging must walk the whole list once in order:\n got %v\nwant %v", paged, want)
	}
}

// alertRulesOfTheInstallationAreReadOnlyToScopedCallers checks that a caller
// limited to some applications reads installation-wide rules and those of its
// own applications, changes only the latter, and never sees other applications'.
func alertRulesOfTheInstallationAreReadOnlyToScopedCallers(t *testing.T, h alertHarness) {
	t.Helper()
	store, admin := h.Store, h.Admin
	ctx := admin.In(t.Context())
	f := newAlertFixture(t, h)
	other := newAlertFixture(t, h)
	installationRule := f.rule("", "Everyone", "true")
	ownRule := f.rule(f.app.ID, "Own", "true")
	foreignRule := f.rule(other.app.ID, "Foreign", "true")
	scoped := scopedOperator(t, store, admin, "rules", f.app.ID).In(t.Context())

	rules, err := store.ListAlertRules(scoped, control.AlertRuleQuery{Scope: tenancy.Only(f.app.ID)})
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	ids := ruleIDs(rules)
	if !slices.Contains(ids, installationRule.ID) || !slices.Contains(ids, ownRule.ID) || slices.Contains(ids, foreignRule.ID) {
		t.Fatalf("a scoped list holds installation and own rules only, got %v", ids)
	}
	for _, id := range []string{installationRule.ID, ownRule.ID} {
		if _, err := store.GetAlertRule(scoped, id); err != nil {
			t.Fatalf("get %s: %v", id, err)
		}
	}
	if _, err := store.GetAlertRule(scoped, foreignRule.ID); !errors.Is(err, control.ErrNotFound) {
		t.Fatalf("another application's rule must be hidden, got %v", err)
	}
	name := "Renamed"
	if _, err := updateRule(scoped, store, installationRule.ID, control.AlertRulePatch{Name: &name}); !errors.Is(err, control.ErrForbidden) {
		t.Fatalf("an installation rule is read-only to a scoped caller, got %v", err)
	}
	if err := store.DeleteAlertRule(scoped, installationRule.ID); !errors.Is(err, control.ErrForbidden) {
		t.Fatalf("an installation rule cannot be deleted by a scoped caller, got %v", err)
	}
	if _, err := store.CreateAlertRule(scoped, control.AlertRule{Name: "New", EventType: "attack", Severity: "low", Target: "https://hooks.example.test/x"}); !errors.Is(err, control.ErrForbidden) {
		t.Fatalf("a scoped caller cannot create an installation rule, got %v", err)
	}
	if _, err := updateRule(scoped, store, ownRule.ID, control.AlertRulePatch{Name: &name}); err != nil {
		t.Fatalf("own rule is editable: %v", err)
	}
	if _, err := store.GetAlertRule(ctx, installationRule.ID); err != nil {
		t.Fatalf("an unscoped caller still changes it: %v", err)
	}
	if _, err := updateRule(admin.In(ctx), store, installationRule.ID, control.AlertRulePatch{Name: &name}); err != nil {
		t.Fatalf("an unscoped caller changes installation rules: %v", err)
	}
}

// alertRulesStoreWhatTheContractAllows checks every event type and severity
// the contract names, the patch semantics and the last-delivery summary.
func alertRulesStoreWhatTheContractAllows(t *testing.T, h alertHarness) {
	t.Helper()
	store, admin := h.Store, h.Admin
	ctx := admin.In(t.Context())
	f := newAlertFixture(t, h)
	for _, eventType := range []string{"attack", "hook", "performance", "crash", "error", "dependency"} {
		for _, severity := range []string{"critical", "high", "medium", "low"} {
			rule, err := store.CreateAlertRule(admin.In(ctx), control.AlertRule{
				ApplicationID: f.app.ID, Name: eventType + "/" + severity, EventType: eventType, Severity: severity, Target: "https://hooks.example.test/a",
			})
			if err != nil || rule.EventType != eventType || rule.Severity != severity || rule.Condition != "true" {
				t.Fatalf("%s/%s: %#v %v", eventType, severity, rule, err)
			}
		}
	}
	rule := f.rule(f.app.ID, "Patched", "hook == sql && severity at_least high")
	description, severity := "pages the on-call", "low"
	updated, err := updateRule(admin.In(ctx), store, rule.ID, control.AlertRulePatch{Description: &description, Severity: &severity})
	if err != nil {
		t.Fatalf("patch: %v", err)
	}
	if updated.Name != "Patched" || updated.Description != description || updated.Severity != "low" || updated.Condition != rule.Condition || updated.Target != rule.Target || !updated.Enabled {
		t.Fatalf("members the patch leaves out must stay: %#v", updated)
	}
	if updated.UpdatedAt.Before(rule.UpdatedAt) {
		t.Fatalf("updated_at must not go back: %#v", updated)
	}
	if _, err := updateRule(admin.In(ctx), store, rule.ID, control.AlertRulePatch{}); !errors.Is(err, control.ErrInvalid) {
		t.Fatalf("an empty patch is invalid, got %v", err)
	}
	info := "info"
	if _, err := updateRule(admin.In(ctx), store, rule.ID, control.AlertRulePatch{Severity: &info}); !errors.Is(err, control.ErrInvalid) {
		t.Fatalf("info is not a notification label, got %v", err)
	}
	if _, err := store.CreateAlertRule(admin.In(ctx), control.AlertRule{ApplicationID: f.app.ID, Name: "info", EventType: "attack", Severity: "info", Target: "https://hooks.example.test/a"}); !errors.Is(err, control.ErrInvalid) {
		t.Fatalf("a created rule's severity is a notification label too, got %v", err)
	}
	badTarget := "ftp://hooks.example.test"
	if _, err := updateRule(admin.In(ctx), store, rule.ID, control.AlertRulePatch{Target: &badTarget}); !errors.Is(err, control.ErrInvalid) {
		t.Fatalf("a patched target is validated, got %v", err)
	}
	if _, err := updateRule(admin.In(ctx), store, "alr_missing", control.AlertRulePatch{Name: &description}); !errors.Is(err, control.ErrNotFound) {
		t.Fatalf("a missing rule is not found, got %v", err)
	}
	if _, err := store.CreateAlertRule(admin.In(ctx), control.AlertRule{ApplicationID: "app_missing", Name: "x", EventType: "attack", Severity: "low", Target: "https://hooks.example.test/x"}); !errors.Is(err, control.ErrInvalid) {
		t.Fatalf("a rule of a missing application is invalid input, got %v", err)
	}
	if got, err := store.GetAlertRule(ctx, rule.ID); err != nil || got.LastDelivery != nil {
		t.Fatalf("a rule that never fired has no last delivery: %#v %v", got, err)
	}
	f.fire("critical")
	listed, err := store.ListAlertRules(ctx, control.AlertRuleQuery{Scope: tenancy.All(), ApplicationID: f.app.ID})
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	var seen int
	for _, listedRule := range listed {
		if listedRule.ID != rule.ID {
			continue
		}
		if seen++; listedRule.LastDelivery == nil || listedRule.LastDelivery.Status != "queued" {
			t.Fatalf("a rule that fired shows its last delivery: %#v", listedRule)
		}
	}
	if seen != 1 {
		t.Fatalf("the patched rule must be listed once, found %d times in %v", seen, ruleIDs(listed))
	}
}

// alertRuleChangedBeforeIngestQueuesNothing checks that an event ingested after
// a rule was disabled or deleted queues nothing for it, through both ingest
// paths, and that an event ingested before is cancelled with the rule.
func alertRuleChangedBeforeIngestQueuesNothing(t *testing.T, h alertHarness) {
	t.Helper()
	store, admin := h.Store, h.Admin
	ctx := admin.In(t.Context())
	f := newAlertFixture(t, h)
	disabled := f.rule(f.app.ID, "Disabled first", "true")
	deleted := f.rule(f.app.ID, "Deleted first", "true")
	live := f.rule(f.app.ID, "Cancelled later", "true")
	f.disable(disabled.ID)
	if err := store.DeleteAlertRule(admin.In(ctx), deleted.ID); err != nil {
		t.Fatal(err)
	}
	f.fire("high")
	f.fireBatch("sql", "high")
	for _, rule := range []control.AlertRule{disabled, deleted} {
		if got := f.deliveries(control.AlertDeliveryQuery{RuleID: rule.ID}); len(got) != 0 {
			t.Fatalf("%s must queue nothing: %s", rule.Name, brief(got))
		}
	}
	if got := f.deliveries(control.AlertDeliveryQuery{RuleID: live.ID, Status: "queued"}); len(got) != 2 {
		t.Fatalf("the live rule queues one delivery per ingest path: %s", brief(got))
	}
	f.disable(live.ID)
	if got := f.deliveries(control.AlertDeliveryQuery{RuleID: live.ID, Status: "cancelled"}); len(got) != 2 {
		t.Fatalf("disabling cancels what both paths queued: %s", brief(f.deliveries(control.AlertDeliveryQuery{RuleID: live.ID})))
	}
}

// alertLastDeliveryShowsOnlyWhatTheCallerMaySee checks that an installation-wide
// rule's last delivery is the newest one the caller may see: within its scope,
// within the application filter and within live applications.
func alertLastDeliveryShowsOnlyWhatTheCallerMaySee(t *testing.T, h alertHarness) {
	t.Helper()
	store, admin := h.Store, h.Admin
	ctx := admin.In(t.Context())
	a := newAlertFixture(t, h)
	b := newAlertFixture(t, h)
	c := newAlertFixture(t, h)
	rule := a.rule("", "Everywhere", "true")
	a.fire("high")
	aDelivery := a.delivery(rule.ID)
	markDelivered(t, store, aDelivery.ID)
	b.fire("high")

	last := func(ctx context.Context, applicationID string) *control.AlertRuleLastDelivery {
		t.Helper()
		got, err := store.GetAlertRule(ctx, rule.ID)
		if err != nil {
			t.Fatalf("get: %v", err)
		}
		query := control.AlertRuleQuery{Scope: tenancy.FromContext(ctx), ApplicationID: applicationID}
		listed, err := store.ListAlertRules(ctx, query)
		if err != nil {
			t.Fatalf("list: %v", err)
		}
		for _, candidate := range listed {
			if candidate.ID == rule.ID {
				if applicationID == "" && fmt.Sprint(candidate.LastDelivery) != fmt.Sprint(got.LastDelivery) {
					t.Fatalf("the list and the detail disagree: %v and %v", candidate.LastDelivery, got.LastDelivery)
				}
				return candidate.LastDelivery
			}
		}
		t.Fatalf("the installation rule is missing from the list")
		return nil
	}
	if got := last(ctx, ""); got == nil || got.Status != "queued" {
		t.Fatalf("an unrestricted caller sees the newest delivery, of application b: %v", got)
	}
	if got := last(tenancy.WithScope(ctx, tenancy.Only(a.app.ID)), ""); got == nil || got.Status != "delivered" || !got.At.Equal(aDelivery.CreatedAt) {
		t.Fatalf("a caller limited to application a must not see application b's delivery: %v", got)
	}
	if got := last(tenancy.WithScope(ctx, tenancy.Only(c.app.ID)), ""); got != nil {
		t.Fatalf("a caller limited to an application the rule never fired for sees no delivery: %v", got)
	}
	if got := last(ctx, a.app.ID); got == nil || got.Status != "delivered" {
		t.Fatalf("the application filter narrows the last delivery too: %v", got)
	}
	if err := store.DeleteApplication(admin.In(ctx), b.app.ID); err != nil {
		t.Fatal(err)
	}
	if got := last(ctx, ""); got == nil || got.Status != "delivered" {
		t.Fatalf("a deleted application's delivery is no longer the last: %v", got)
	}
}

// alertSendClaimedBeforeItsApplicationWasDeletedIsRefused checks deliveries a
// worker claimed before their application was deleted, of an installation
// rule and of the application's own: neither may begin its send.
func alertSendClaimedBeforeItsApplicationWasDeletedIsRefused(t *testing.T, h alertHarness) {
	t.Helper()
	store, admin := h.Store, h.Admin
	ctx := admin.In(t.Context())
	f := newAlertFixture(t, h)
	rules := []control.AlertRule{f.rule("", "Everywhere", "true"), f.rule(f.app.ID, "Own", "true")}
	f.fire("high")
	ids := []string{f.delivery(rules[0].ID).ID, f.delivery(rules[1].ID).ID}
	if claimed := claimAs(t, store, "worker-a", time.Minute); len(claimed) != 2 {
		t.Fatalf("the worker claims both deliveries: %s", brief(slices.Collect(maps.Values(claimed))))
	}
	if err := store.DeleteApplication(admin.In(ctx), f.app.ID); err != nil {
		t.Fatal(err)
	}
	for i, id := range ids {
		if err := store.BeginAlertDispatch(ctx, "worker-a", id, time.Minute); !errors.Is(err, control.ErrLeaseLost) {
			t.Fatalf("the %s rule's delivery of a deleted application must not be sent, got %v", rules[i].Name, err)
		}
	}
}

// alertCleanupOfOneApplicationKeepsAnothersDeliveries checks maintenance
// cleanup limited to one application: cleaning its deliveries leaves another
// application's alone, and cleaning only its events takes the deliveries of
// those events with them, as removing an event always does.
func alertCleanupOfOneApplicationKeepsAnothersDeliveries(t *testing.T, h alertHarness) {
	t.Helper()
	store, admin := h.Store, h.Admin
	a, b := newAlertFixture(t, h), newAlertFixture(t, h)
	a.rule("", "Everywhere", "true")
	a.fire("high")
	b.fire("high")
	cleanup := func(request control.MaintenanceCleanupRequest) control.MaintenanceCleanupCounts {
		t.Helper()
		request.ApplicationID, request.Before, request.Confirmation = a.app.ID, time.Now().Add(time.Hour), control.CleanupConfirmation
		report, err := store.MaintenanceCleanup(admin.In(t.Context()), request)
		if err != nil {
			t.Fatalf("cleanup: %v", err)
		}
		return report.Counts
	}
	stored := func() [2]int { return [2]int{h.StoredDeliveries(t, a.app.ID), h.StoredDeliveries(t, b.app.ID)} }

	if counts := cleanup(control.MaintenanceCleanupRequest{IncludeAlertDeliveries: true}); counts.AlertDeliveries != 1 || stored() != [2]int{0, 1} {
		t.Fatalf("cleaning application a's deliveries removes its one and keeps b's: counted %d, stored a and b %v", counts.AlertDeliveries, stored())
	}
	a.fire("high")
	if counts := cleanup(control.MaintenanceCleanupRequest{IncludeEvents: true}); counts.Events != 2 || counts.CascadedAlertDeliveries != 1 || stored() != [2]int{0, 1} {
		t.Fatalf("cleaning application a's events removes both and the delivery of the second, and keeps b's: counted %+v, stored a and b %v", counts, stored())
	}
}

// alertSendInFlightWhenItsApplicationIsDeletedFinishes checks the sends a
// worker had begun when their application was deleted, of an installation
// rule and of the application's own: each finishes and records how it ended,
// as BeginAlertDispatch promises. A send that was delivered stays delivered;
// one that asks for a retry ends cancelled, since nothing of a deleted
// application is sent again. Neither shows in a read afterwards.
func alertSendInFlightWhenItsApplicationIsDeletedFinishes(t *testing.T, h alertHarness) {
	t.Helper()
	store, admin := h.Store, h.Admin
	ctx := admin.In(t.Context())
	f := newAlertFixture(t, h)
	everywhere, own := f.rule("", "Everywhere", "true"), f.rule(f.app.ID, "Own", "true")
	f.fire("high")
	delivered, retried := f.delivery(everywhere.ID).ID, f.delivery(own.ID).ID
	claimAs(t, store, "worker-a", time.Minute)
	begin(t, store, "worker-a", delivered)
	begin(t, store, "worker-a", retried)
	if err := store.DeleteApplication(admin.In(ctx), f.app.ID); err != nil {
		t.Fatal(err)
	}
	if got, err := store.CompleteAlertDelivery(ctx, "worker-a", delivered, "delivered", "", 0); err != nil || got.Status != "delivered" || got.Attempts != 1 {
		t.Fatalf("a send that was delivered records it: %#v %v", got, err)
	}
	if got, err := store.CompleteAlertDelivery(ctx, "worker-a", retried, "queued", "the target did not answer", time.Second); err != nil || got.Status != "cancelled" || got.Attempts != 1 || got.NextAttemptAt != nil {
		t.Fatalf("a send that asks for a retry ends cancelled: %#v %v", got, err)
	}
	h.Elapse(t, time.Hour)
	if claimed := claimAs(t, store, "worker-b", time.Minute); len(claimed) != 0 {
		t.Fatalf("nothing of a deleted application is sent again: %s", brief(slices.Collect(maps.Values(claimed))))
	}
	if got := f.deliveries(control.AlertDeliveryQuery{RuleID: everywhere.ID}); len(got) != 0 {
		t.Fatalf("deliveries of a deleted application are not listed: %s", brief(got))
	}
}

// alertDeliveriesGoWithTheirPurgedEvent checks a purge from the recycle bin:
// the purged event's deliveries go with it, as they do with an event cleanup
// purges, and another event's stay.
func alertDeliveriesGoWithTheirPurgedEvent(t *testing.T, h alertHarness) {
	t.Helper()
	store, admin := h.Store, h.Admin
	ctx := admin.In(t.Context())
	f := newAlertFixture(t, h)
	rule := f.rule(f.app.ID, "Every attack", "true")
	f.fire("high")
	f.fire("high")
	fired := f.deliveries(control.AlertDeliveryQuery{RuleID: rule.ID})
	if len(fired) != 2 {
		t.Fatalf("each event fires the rule once: %s", brief(fired))
	}
	purged, kept := fired[0].EventID, fired[1].EventID
	for _, step := range []struct {
		name   string
		change func(context.Context, []string) ([]string, error)
	}{{"delete", store.DeleteEvents}, {"purge", store.PurgeEvents}} {
		if ids, err := step.change(admin.In(ctx), []string{purged}); err != nil || len(ids) != 1 {
			t.Fatalf("%s the event: %v %v", step.name, ids, err)
		}
	}
	if stored := h.StoredDeliveries(t, f.app.ID); stored != 1 {
		t.Fatalf("the purged event's delivery is gone and the other stays, got %d stored", stored)
	}
	if got := f.deliveries(control.AlertDeliveryQuery{RuleID: rule.ID}); len(got) != 1 || got[0].EventID != kept {
		t.Fatalf("only the other event's delivery is listed: %s", brief(got))
	}
}

// alertIngestAfterItsApplicationWasDeletedQueuesNothing checks an ingest that
// was authorized before its application was deleted and runs after: through
// either ingest path it is refused as unauthorized and stores no delivery, and
// the installation rule's last delivery stays the one before.
func alertIngestAfterItsApplicationWasDeletedQueuesNothing(t *testing.T, h alertHarness) {
	t.Helper()
	store, admin := h.Store, h.Admin
	ctx := admin.In(t.Context())
	f := newAlertFixture(t, h)
	rule := f.rule("", "Everywhere", "true")
	f.fire("high")
	before := f.delivery(rule.ID)
	markDelivered(t, store, before.ID)
	authorized := storetest.AsAgentOf(t, store, f.app)
	if err := store.DeleteApplication(admin.In(ctx), f.app.ID); err != nil {
		t.Fatal(err)
	}
	stored := h.StoredDeliveries(t, f.app.ID)
	if _, err := store.IngestEvent(authorized, f.event("sql", "high")); !errors.Is(err, control.ErrUnauthorized) {
		t.Fatalf("a single ingest after the delete is refused, got %v", err)
	}
	late := f.event("sql", "high")
	late.ID = control.NewID("client")
	if _, err := store.IngestEventsBatch(authorized, []control.SecurityEvent{late}); !errors.Is(err, control.ErrUnauthorized) {
		t.Fatalf("a batch ingest after the delete is refused, got %v", err)
	}
	if late := h.StoredDeliveries(t, f.app.ID) - stored; late != 0 {
		t.Fatalf("the late ingests store no delivery, got %d", late)
	}
	if got := f.deliveries(control.AlertDeliveryQuery{RuleID: rule.ID}); len(got) != 0 {
		t.Fatalf("deliveries of a deleted application are not listed: %s", brief(got))
	}
	if got, err := store.GetAlertRule(ctx, rule.ID); err != nil || got.LastDelivery != nil {
		t.Fatalf("the rule's last delivery is not one of a deleted application: %v %v", got.LastDelivery, err)
	}
	if claimed := mustClaim(t, store); len(claimed) != 0 {
		t.Fatalf("nothing of a deleted application is sent: %s", brief(claimed))
	}
}

// TestPostgresStoreAlertRulesFireOnlyForTheirApplication checks that a rule of
// one application queues a delivery for that application's event and none for
// the same event of another application.
func TestPostgresStoreAlertRulesFireOnlyForTheirApplication(t *testing.T) {
	store, admin := openScratchStore(t)
	h := alertHarness{Store: store, Admin: admin}
	a, b := newAlertFixture(t, h), newAlertFixture(t, h)
	rule := a.rule(a.app.ID, "Application a only", "true")
	a.fire("high")
	b.fire("high")
	if got := a.deliveries(control.AlertDeliveryQuery{RuleID: rule.ID}); len(got) != 1 || got[0].ApplicationID != a.app.ID {
		t.Fatalf("the rule fires once, for its own application's event: %s", brief(got))
	}
	if got := b.deliveries(control.AlertDeliveryQuery{ApplicationID: b.app.ID}); len(got) != 0 {
		t.Fatalf("another application's event queues nothing for the rule: %s", brief(got))
	}
}
