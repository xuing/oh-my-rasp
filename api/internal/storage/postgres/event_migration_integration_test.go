package postgres

import (
	"database/sql"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/control/storetest"
	"github.com/ohmyrasp/control-plane/internal/storage/migrations"
	"github.com/ohmyrasp/control-plane/internal/storage/pgtest"
	"golang.org/x/crypto/bcrypt"
)

// installationBeforeEvents is an installation migrated up to, not including,
// the events migration, holding the rows a release that shipped before this
// change wrote when it started: its organization and bootstrap
// administrator. They are written as that release wrote them, in SQL,
// because this release's startup also reads and writes what later migrations
// add.
type installationBeforeEvents struct {
	db      *sql.DB
	pending []migrations.Migration
}

func openInstallationBeforeEvents(t *testing.T) *installationBeforeEvents {
	t.Helper()
	db := pgtest.Empty(t)
	all, err := migrations.List(migrations.Postgres)
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(all, func(m migrations.Migration) bool { return strings.Contains(m.Name, "browse_and_purge_events") })
	if i < 0 {
		t.Fatal("events migration not found")
	}
	for _, migration := range all[:i] {
		if _, err := db.ExecContext(t.Context(), migration.SQL); err != nil {
			t.Fatalf("%s: %v", migration.Name, err)
		}
	}
	inst := &installationBeforeEvents{db: db, pending: all[i:]}
	inst.exec(t, `INSERT INTO installation_state (id) VALUES (TRUE)`)
	inst.exec(t, `INSERT INTO organizations (id, name) VALUES ($1, 'Default Organization')`, legacyOrganizationID)
	inst.insertUser(t, defaultAdminID, "admin@ohmyrasp.local", integrationAdminPassword, "admin", "security_engineer")
	return inst
}

func (inst *installationBeforeEvents) exec(t *testing.T, statement string, args ...any) {
	t.Helper()
	if _, err := inst.db.ExecContext(t.Context(), statement, args...); err != nil {
		t.Fatalf("%s: %v", statement, err)
	}
}

// insertUser stores an account of the organization as the old release did.
func (inst *installationBeforeEvents) insertUser(t *testing.T, id string, email string, password string, roles ...string) {
	t.Helper()
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	inst.exec(t, `INSERT INTO users (id, organization_id, email, name, password_hash, roles) VALUES ($1, $2, $3, $1, $4, $5)`,
		id, legacyOrganizationID, email, string(hash), roles)
}

// insertEvent stores an event with the columns the old schema has; extra
// sets more of them.
func (inst *installationBeforeEvents) insertEvent(t *testing.T, id string, extra string, args ...any) {
	t.Helper()
	inst.exec(t, `
		INSERT INTO event_ingest_outbox (id, type, application_id, environment_id, agent_id, severity, message, attributes, occurred_at)
		VALUES ($1, 'hook', 'app_old', 'env_old', 'agt_old', ' FATAL ', 'old payload', '{}'::jsonb, now() - interval '1 day')`, id)
	if extra != "" {
		inst.exec(t, `UPDATE event_ingest_outbox SET `+extra+` WHERE id = $1`, append([]any{id}, args...)...)
	}
}

// upgrade applies the pending migrations and starts this release on the
// result, as an upgrade does.
func (inst *installationBeforeEvents) upgrade(t *testing.T) *Store {
	t.Helper()
	for _, migration := range inst.pending {
		if _, err := inst.db.ExecContext(t.Context(), migration.SQL); err != nil {
			t.Fatalf("%s: %v", migration.Name, err)
		}
	}
	store := must(NewStore(inst.db, time.Now).WithBootstrapAdmin("admin@ohmyrasp.local", integrationAdminPassword, "Default Admin"))
	if err := store.EnsureSeedData(t.Context()); err != nil {
		t.Fatalf("start the upgraded installation: %v", err)
	}
	return store
}

// Upgrading marks every month that holds events unprojected, whatever the
// old delivery markers said, so one reconcile rebuilds analytics (which the
// ClickHouse migrations recreate empty) from every event Postgres holds, the
// recycle bin included.
func TestPostgresUpgradeProjectsEveryStoredEvent(t *testing.T) {
	ctx := t.Context()
	inst := openInstallationBeforeEvents(t)
	inst.insertEvent(t, "evt_delivered", `delivered_to_clickhouse_at = now()`)
	inst.insertEvent(t, "evt_never_sent", ``)
	inst.insertEvent(t, "evt_recycled", `delivered_to_clickhouse_at = now(), deleted_at = now(), deleted_by = $2`, defaultAdminID)
	inst.insertEvent(t, "evt_last_year", `occurred_at = now() - interval '1 year'`)
	store := inst.upgrade(t)
	if months, err := store.UnprojectedEventMonths(ctx); err != nil || months != 2 {
		t.Fatalf("expected both months with events unprojected, got %d (%v)", months, err)
	}
	analytics := &captureAnalytics{}
	store = store.WithEventAnalytics(analytics)
	if rebuilt, err := store.ReconcileEventProjection(ctx); err != nil || rebuilt != 2 {
		t.Fatalf("expected both months rebuilt, got %d (%v)", rebuilt, err)
	}
	held := 0
	for _, events := range analytics.months {
		held += len(events)
	}
	if months, err := store.UnprojectedEventMonths(ctx); err != nil || months != 0 || held != 4 {
		t.Fatalf("expected analytics to hold all 4 events and no month left, got %d events, %d months (%v)", held, months, err)
	}
}

// An event recycled before the upgrade keeps its deleter's id and gains the
// email the user had then, and neither changes when the user is renamed or
// deleted afterwards.
func TestPostgresUpgradeRecordsDeletersAsTheyWere(t *testing.T) {
	ctx := t.Context()
	inst := openInstallationBeforeEvents(t)
	const operatorID = "usr_early"
	inst.insertUser(t, operatorID, "early@example.test", "operator-password-1", "security_engineer")
	inst.insertEvent(t, "evt_recycled_before", `deleted_at = now(), deleted_by = $2`, operatorID)
	store := inst.upgrade(t)
	admin := storetest.SignIn(t, store, "admin@ohmyrasp.local", integrationAdminPassword)
	renamed := "Renamed"
	if _, err := storetest.EditUser(admin.In(ctx), store, operatorID, control.UserPatch{Name: &renamed}); err != nil {
		t.Fatalf("rename: %v", err)
	}
	if err := store.DeleteUser(admin.In(ctx), operatorID); err != nil {
		t.Fatalf("delete user: %v", err)
	}
	event, err := store.GetEvent(admin.In(ctx), "evt_recycled_before")
	if err != nil || event.DeletedBy == nil || *event.DeletedBy != control.UserActor(operatorID, "early@example.test", "") {
		t.Fatalf("expected the deleter recorded as they were, got %#v (%v)", event.DeletedBy, err)
	}
}

// Upgrading reads every stored severity once, as control.NormalizeEventSeverity
// does, and keeps the value stored before as the reported one.
func TestPostgresUpgradeReadsStoredSeveritiesAsTheNormalizerDoes(t *testing.T) {
	ctx := t.Context()
	inst := openInstallationBeforeEvents(t)
	reported := []string{"critical", "FATAL", " warn ", "\u00a0High\u2003", "\tdebug\n", "notice", "weird", "", "\u200bhigh"}
	for aliased := range control.EventSeverityAliases {
		reported = append(reported, aliased)
	}
	for i, severity := range reported {
		inst.insertEvent(t, fmt.Sprintf("evt_severity_%d", i), `severity = $2`, severity)
	}
	inst.upgrade(t)
	for i, severity := range reported {
		var stored, kept string
		if err := inst.db.QueryRowContext(ctx, `SELECT severity, reported_severity FROM event_ingest_outbox WHERE id = $1`, fmt.Sprintf("evt_severity_%d", i)).Scan(&stored, &kept); err != nil {
			t.Fatal(err)
		}
		if want := control.NormalizeEventSeverity(severity); stored != want || kept != severity {
			t.Fatalf("%q: expected %q kept as reported and read as %q, got %q read as %q", severity, severity, want, kept, stored)
		}
	}
}
