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
)

// installationBeforeEvents is an installation migrated up to, not including,
// the events migration, seeded as such an installation would be: the schema
// of a release that shipped before this change.
type installationBeforeEvents struct {
	db      *sql.DB
	dsn     string
	store   *Store
	adminID string
	pending []migrations.Migration
}

func openInstallationBeforeEvents(t *testing.T) *installationBeforeEvents {
	t.Helper()
	db, dsn := openScratchSchema(t, false)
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
	store := must(NewStore(db, time.Now).WithBootstrapAdmin("admin@ohmyrasp.local", integrationAdminPassword, "Default Admin"))
	if err := store.EnsureSeedData(t.Context()); err != nil {
		t.Fatalf("seed: %v", err)
	}
	var adminID string
	if err := db.QueryRowContext(t.Context(), `SELECT id FROM users WHERE email = 'admin@ohmyrasp.local'`).Scan(&adminID); err != nil {
		t.Fatal(err)
	}
	return &installationBeforeEvents{db: db, dsn: dsn, store: store, adminID: adminID, pending: all[i:]}
}

// insertEvent stores an event with the columns the old schema has; extra
// sets more of them.
func (inst *installationBeforeEvents) insertEvent(t *testing.T, id string, extra string, args ...any) {
	t.Helper()
	if _, err := inst.db.ExecContext(t.Context(), `
		INSERT INTO event_ingest_outbox (id, type, application_id, environment_id, agent_id, severity, message, attributes, occurred_at)
		VALUES ($1, 'hook', 'app_old', 'env_old', 'agt_old', ' FATAL ', 'old payload', '{}'::jsonb, now() - interval '1 day')`, id); err != nil {
		t.Fatalf("insert %s: %v", id, err)
	}
	if extra != "" {
		if _, err := inst.db.ExecContext(t.Context(), `UPDATE event_ingest_outbox SET `+extra+` WHERE id = $1`, append([]any{id}, args...)...); err != nil {
			t.Fatalf("update %s: %v", id, err)
		}
	}
}

func (inst *installationBeforeEvents) upgrade(t *testing.T) {
	t.Helper()
	for _, migration := range inst.pending {
		if _, err := inst.db.ExecContext(t.Context(), migration.SQL); err != nil {
			t.Fatalf("%s: %v", migration.Name, err)
		}
	}
}

// Upgrading gives every stored event a generation of its own and leaves each
// unprojected, whatever the old delivery marker said, so the outbox worker
// projects every event Postgres holds into the generation-keyed tables (which
// the ClickHouse migrations start empty).
func TestPostgresUpgradeReprojectsEveryStoredEvent(t *testing.T) {
	ctx := t.Context()
	inst := openInstallationBeforeEvents(t)
	ids := []string{"evt_delivered", "evt_never_sent", "evt_recycled"}
	inst.insertEvent(t, ids[0], `delivered_to_clickhouse_at = now()`)
	inst.insertEvent(t, ids[1], ``)
	inst.insertEvent(t, ids[2], `delivered_to_clickhouse_at = now(), deleted_at = now(), deleted_by = $2`, inst.adminID)
	inst.upgrade(t)

	rows, err := inst.db.QueryContext(ctx, `SELECT id, generation FROM event_ingest_outbox WHERE projected_at IS NULL ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	generations := map[string]int64{}
	for rows.Next() {
		var id string
		var generation int64
		if err := rows.Scan(&id, &generation); err != nil {
			t.Fatal(err)
		}
		generations[id] = generation
	}
	rows.Close()
	if len(generations) != len(ids) || generations[ids[0]] == generations[ids[1]] || generations[ids[1]] == generations[ids[2]] || generations[ids[0]] == generations[ids[2]] {
		t.Fatalf("expected every event unprojected under a generation of its own, got %v", generations)
	}
	analytics := newAnalyticsStore()
	worker := NewStore(inst.db, time.Now).WithEventAnalytics(analytics)
	if drained, err := worker.DrainEventOutboxWithLease(ctx, "upgrade", 100, time.Minute); err != nil || drained != len(ids) {
		t.Fatalf("expected the worker to re-project every event, drained %d (%v)", drained, err)
	}
	for _, id := range ids {
		if live := analytics.liveGenerations(id); !slices.Equal(live, []int64{generations[id]}) {
			t.Fatalf("expected %s projected under generation %d, got %v", id, generations[id], live)
		}
	}
	if _, err := inst.db.ExecContext(ctx, `UPDATE event_ingest_outbox SET generation = 1 WHERE id = $1`, ids[0]); err == nil {
		t.Fatal("expected a generation to be immutable")
	}
}

// An event recycled before the upgrade keeps its deleter's id and gains the
// email the user had then, and neither changes when the user is renamed or
// deleted afterwards.
func TestPostgresUpgradeRecordsDeletersAsTheyWere(t *testing.T) {
	ctx := t.Context()
	inst := openInstallationBeforeEvents(t)
	admin := storetest.SignIn(t, inst.store, "admin@ohmyrasp.local", integrationAdminPassword)
	operator, err := inst.store.CreateUser(ctx, admin, control.NewUser{
		Email: "early@example.test", Name: "Early", Password: "operator-password-1", Roles: []control.Role{control.RoleSecurityEngineer}, Access: control.UserAccess{Mode: control.AccessAll},
	})
	if err != nil {
		t.Fatal(err)
	}
	inst.insertEvent(t, "evt_recycled_before", `deleted_at = now(), deleted_by = $2`, operator.ID)
	inst.upgrade(t)
	store := NewStore(inst.db, time.Now)
	renamed := "Renamed"
	if _, err := store.UpdateUser(ctx, admin, operator.ID, control.UserPatch{Name: &renamed}); err != nil {
		t.Fatalf("rename: %v", err)
	}
	if _, err := inst.db.ExecContext(ctx, `DELETE FROM users WHERE id = $1`, operator.ID); err != nil {
		t.Fatalf("delete user: %v", err)
	}
	event, err := store.GetEvent(ctx, "evt_recycled_before")
	if err != nil || event.DeletedBy == nil || *event.DeletedBy != (control.EventDeleter{UserID: operator.ID, Email: "early@example.test"}) {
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
