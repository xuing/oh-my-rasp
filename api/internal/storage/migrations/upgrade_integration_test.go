package migrations

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2"
	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/storage/installationlock"
	"github.com/ohmyrasp/control-plane/internal/storage/migrations/preflight"
	"github.com/ohmyrasp/control-plane/internal/storage/pgtest"
	"github.com/ohmyrasp/control-plane/internal/storage/postgres"
	"github.com/ohmyrasp/control-plane/internal/testenv"
)

// What the fixtures under testdata/v040 hold. Release v0.4.0's own API wrote
// them (testdata/v040/record.py): seeded is an installation after its first
// start, rolledOut one whose operator then rolled a policy out to every agent,
// and canary one whose operator then put the application's agents on a 25%
// canary of the policy's next version.
const (
	seeded    = "seeded"
	rolledOut = "rolled_out"
	canary    = "canary"

	v040AdminEmail    = "admin@ohmyrasp.local"
	v040AdminPassword = "change-me-v040"
	v040Policy        = "pol_14c91d01d735532d"
)

// v040 is an installation as release v0.4.0 left it: both stores at the
// release's last migration with a record that holds no checksums, and in
// PostgreSQL the rows of the fixture.
func v040(t *testing.T, fixture string) Stores {
	t.Helper()
	ctx := t.Context()
	stores := Stores{ClickHouse: scratchClickHouse(t)}
	stores.Postgres = pgtest.Empty(t)
	if err := ApplyPostgresUpTo(ctx, stores.Postgres, released[Postgres]); err != nil {
		t.Fatalf("migrate postgres to release %s: %v", lastRelease, err)
	}
	if err := ApplyClickHouseUpTo(ctx, stores.ClickHouse, released[ClickHouse]); err != nil {
		t.Fatalf("migrate clickhouse to release %s: %v", lastRelease, err)
	}
	for _, db := range []*sql.DB{stores.Postgres, stores.ClickHouse} {
		if _, err := db.ExecContext(ctx, `ALTER TABLE schema_migrations DROP COLUMN checksum`); err != nil {
			t.Fatalf("leave the migration record as the release wrote it: %v", err)
		}
	}
	rows, err := os.ReadFile("testdata/v040/" + fixture + ".sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stores.Postgres.ExecContext(ctx, string(rows)); err != nil {
		t.Fatalf("load the %s fixture: %v", fixture, err)
	}
	return stores
}

// scratchClickHouse is an empty ClickHouse database of the test's own.
func scratchClickHouse(t *testing.T) *sql.DB {
	t.Helper()
	options, err := clickhouse.ParseDSN(testenv.Require(t, testenv.ClickHouseDSN))
	if err != nil {
		t.Fatalf("parse the test DSN: %v", err)
	}
	owner := clickhouse.OpenDB(options)
	t.Cleanup(func() { _ = owner.Close() })
	name := fmt.Sprintf("cv2_upg_scratch_%016x", rand.Uint64())
	if _, err := owner.ExecContext(t.Context(), "CREATE DATABASE "+name); err != nil {
		t.Fatalf("create database: %v", err)
	}
	t.Cleanup(func() {
		if _, err := owner.ExecContext(context.Background(), "DROP DATABASE "+name); err != nil {
			t.Errorf("drop database %s: %v", name, err)
		}
	})
	scratch := *options
	scratch.Auth.Database = name
	db := clickhouse.OpenDB(&scratch)
	t.Cleanup(func() { _ = db.Close() })
	return db
}

// contents is everything the stores hold: every column of every table, and
// every row. Two equal contents mean nothing was written between them.
func contents(t *testing.T, stores Stores) string {
	t.Helper()
	ctx := t.Context()
	var out strings.Builder
	read := func(db *sql.DB, query string, args ...any) []string {
		rows, err := db.QueryContext(ctx, query, args...)
		if err != nil {
			t.Fatalf("%s: %v", query, err)
		}
		defer rows.Close()
		var lines []string
		for rows.Next() {
			var line string
			if err := rows.Scan(&line); err != nil {
				t.Fatal(err)
			}
			lines = append(lines, line)
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		return lines
	}
	columns := read(stores.Postgres, `
		SELECT table_name || '.' || column_name || ' ' || data_type FROM information_schema.columns
		WHERE table_schema = current_schema() ORDER BY table_name, ordinal_position`)
	out.WriteString(strings.Join(columns, "\n"))
	for _, table := range read(stores.Postgres, `SELECT tablename::text FROM pg_tables WHERE schemaname = current_schema() ORDER BY 1`) {
		out.WriteString("\n" + table + ":\n" + strings.Join(read(stores.Postgres, `SELECT t::text FROM `+table+` t ORDER BY 1`), "\n"))
	}
	if stores.ClickHouse != nil {
		out.WriteString("\nclickhouse:\n" + strings.Join(read(stores.ClickHouse, `
			SELECT concat(table, '.', name, ' ', type) FROM system.columns WHERE database = currentDatabase() ORDER BY table, position`), "\n"))
		out.WriteString("\n" + strings.Join(read(stores.ClickHouse, `
			SELECT concat(name, ' ', toString(total_rows)) FROM system.tables WHERE database = currentDatabase() ORDER BY name`), "\n"))
	}
	return out.String()
}

// requireRefused upgrades and expects a refusal that names every fact and
// leaves both stores exactly as they were.
func requireRefused(t *testing.T, stores Stores, facts ...string) preflight.Refused {
	t.Helper()
	before := contents(t, stores)
	err := Upgrade(t.Context(), stores)
	var refused preflight.Refused
	if !errors.As(err, &refused) {
		t.Fatalf("expected the upgrade to be refused, got %v", err)
	}
	for _, fact := range facts {
		if !strings.Contains(err.Error(), fact) {
			t.Errorf("the refusal does not name %q:\n%v", fact, err)
		}
	}
	for _, refusal := range refused {
		if refusal.Subject == "" || refusal.Problem == "" || refusal.Remedy == "" {
			t.Errorf("a refusal says what, why and what to do: %+v", refusal)
		}
	}
	if after := contents(t, stores); after != before {
		t.Fatalf("a refused upgrade wrote to the stores:\n%s", firstDifference(before, after))
	}
	return refused
}

func firstDifference(before, after string) string {
	was, is := strings.Split(before, "\n"), strings.Split(after, "\n")
	for i := range min(len(was), len(is)) {
		if was[i] != is[i] {
			return fmt.Sprintf("line %d was %q and is %q", i, was[i], is[i])
		}
	}
	return fmt.Sprintf("%d lines became %d", len(was), len(is))
}

// recordedChecksums is each recorded migration's name with its checksum.
func recordedChecksums(t *testing.T, db *sql.DB, dialect Dialect) []string {
	t.Helper()
	history, err := readHistory(t.Context(), db, dialect)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, row := range history {
		out = append(out, row.name+" "+row.checksum)
	}
	return out
}

func requireAtThisBuild(t *testing.T, stores Stores) {
	t.Helper()
	for dialect, db := range map[Dialect]*sql.DB{Postgres: stores.Postgres, ClickHouse: stores.ClickHouse} {
		all, err := List(dialect)
		if err != nil {
			t.Fatal(err)
		}
		var want []string
		for _, migration := range all {
			want = append(want, migration.Name+" "+migration.Checksum)
		}
		if got := recordedChecksums(t, db, dialect); !slices.Equal(got, want) {
			t.Fatalf("%s records %d migrations, want all %d with this build's checksums:\n%s", dialect, len(got), len(want), strings.Join(got, "\n"))
		}
	}
	if err := Verify(t.Context(), stores); err != nil {
		t.Fatalf("the API would not start on the upgraded stores: %v", err)
	}
}

// The acceptance of an upgrade: an installation of release v0.4.0 that nobody
// touched upgrades with no operator step, and what it runs afterwards is what
// it ran: the administrator signs in with the same password, and the seeded
// application's agents read the protection settings v0.4.0 seeded.
func TestAnUntouchedV040InstallationUpgradesWithNoOperatorStep(t *testing.T) {
	stores := v040(t, seeded)
	ctx := t.Context()
	if err := Verify(ctx, stores); err == nil || !strings.Contains(err.Error(), "run ohmyrasp-migrate first") {
		t.Fatalf("the API must not start on a release's schema before the upgrade: %v", err)
	}
	if err := Upgrade(ctx, stores); err != nil {
		t.Fatalf("upgrade: %v", err)
	}
	requireAtThisBuild(t, stores)
	if err := Upgrade(ctx, stores); err != nil {
		t.Fatalf("a second upgrade has nothing to do and must say so by succeeding: %v", err)
	}

	store := postgres.NewStore(stores.Postgres, time.Now)
	if err := store.EnsureSeedData(ctx); err != nil {
		t.Fatalf("start on the upgraded installation: %v", err)
	}
	if _, user, err := store.Login(ctx, v040AdminEmail, v040AdminPassword); err != nil || user.ID != "usr_admin" {
		t.Fatalf("the administrator of the old installation signs in: %v, %+v", err, user)
	}
	config, err := store.ResolveApplicationConfig(ctx, "app_default", "env_default")
	if err != nil {
		t.Fatal(err)
	}
	// v0.4.0 seeded: {"mode": "monitor", "outside_request": "block",
	// "block_reflection_abuse": true, "block_process_execution": true}.
	if config.Hardening != control.DefaultHardening() || config.Hardening.Mode != control.HardeningMonitor {
		t.Fatalf("the seeded application's agents read other hardening than v0.4.0 seeded: %+v", config.Hardening)
	}
	if config.Allowlist.Enabled || len(config.Allowlist.Entries) != 0 || config.DecisionModel != nil {
		t.Fatalf("the seeded application's agents read an allowlist or a model v0.4.0 did not seed: %+v", config)
	}
}

// A policy rolled out to every agent converts: each agent enforces the same
// version's rules after the upgrade.
func TestAV040InstallationWithAFullRolloutKeepsWhatEveryAgentEnforces(t *testing.T) {
	stores := v040(t, rolledOut)
	ctx := t.Context()
	if err := Upgrade(ctx, stores); err != nil {
		t.Fatalf("upgrade: %v", err)
	}
	requireAtThisBuild(t, stores)
	store := postgres.NewStore(stores.Postgres, time.Now)
	for _, agent := range []string{"agt_8a7c1d0e89d166bd", "agt_4e9f77cb35147b69"} {
		policy, err := store.GetAgentPolicy(ctx, agent)
		if err != nil {
			t.Fatalf("%s: %v", agent, err)
		}
		// v0.4.0 served both agents version 1, whose one rule blocks.
		if policy.PolicyID != v040Policy || policy.Version != 1 || len(policy.Rules) != 1 || policy.Rules[0].ID != "rule_1" || policy.Rules[0].Action != "block" {
			t.Fatalf("%s enforces %s version %d with rules %+v, and enforced version 1 of %s before", agent, policy.PolicyID, policy.Version, policy.Rules, v040Policy)
		}
	}
}

// A canary below 100% cannot be carried over: v0.4.0 places hosts in it by
// String.hashCode of the agent id (one of the fixture's agents is inside the
// 25%, in bucket 7, and five are outside it), and assignments place them by
// another hash. The upgrade is refused before either store is
// written, and the report names the policy and what the operator does.
func TestAV040InstallationInACanaryIsRefusedBeforeAnythingIsWritten(t *testing.T) {
	stores := v040(t, canary)
	refused := requireRefused(t, stores,
		`version 2 of policy "Baseline" (`+v040Policy+`)`, "canary at 25%", "at application app_default", "by agents of environment env_default",
		"finish the rollout at 100% or roll the policy back",
		// The canary rolled version 1 back, and the organization still names it.
		`version 1 of policy "Baseline" (`+v040Policy+`)`, "rolled_back and still assigned", "at organization org_default")
	if len(refused) != 2 {
		t.Errorf("expected one refusal for each version, got %d:\n%v", len(refused), refused)
	}

	// What an operator reads before upgrading says the same, and the API does
	// not start on the installation either.
	report, err := Preflight(t.Context(), stores)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(report.Refusals, []preflight.Refusal(refused)) {
		t.Errorf("the preflight reports %+v, and the upgrade refused %+v", report.Refusals, refused)
	}
	if err := Verify(t.Context(), stores); err == nil {
		t.Error("the API started on an installation whose upgrade is refused")
	}
}

// Once the operator finishes the rollout on v0.4.0, the same installation
// upgrades: the canary fixture with the rollout v0.4.0 writes at 100%.
func TestTheCanaryInstallationUpgradesOnceItsRolloutIsFinished(t *testing.T) {
	stores := v040(t, canary)
	// RolloutPolicy of v0.4.0 for {version: 2, canary_percent: 100} at the
	// organization: the version becomes active at 100%, and the organization
	// and every agent whose application and environment name no policy point
	// at it. The application's own rollout is finished the same way.
	if _, err := stores.Postgres.ExecContext(t.Context(), `
		UPDATE policy_versions SET status = 'active', canary_percent = 100 WHERE policy_id = '`+v040Policy+`' AND version = 2;
		UPDATE organizations SET policy_version = 2;
	`); err != nil {
		t.Fatal(err)
	}
	if err := Upgrade(t.Context(), stores); err != nil {
		t.Fatalf("upgrade: %v", err)
	}
	requireAtThisBuild(t, stores)
}

// Both stores are judged before either is written: a ClickHouse record this
// build cannot stand on refuses the upgrade with PostgreSQL untouched.
func TestARefusalInOneStoreLeavesTheOtherUnwritten(t *testing.T) {
	stores := v040(t, seeded)
	ctx := t.Context()
	// ClickHouse ran a migration no release shipped, before checksums were recorded.
	if err := ApplyClickHouseUpTo(ctx, stores.ClickHouse, released[ClickHouse]+1); err != nil {
		t.Fatal(err)
	}
	if _, err := stores.ClickHouse.ExecContext(ctx, `ALTER TABLE schema_migrations DROP COLUMN checksum`); err != nil {
		t.Fatal(err)
	}
	all, err := List(ClickHouse)
	if err != nil {
		t.Fatal(err)
	}
	requireRefused(t, stores, "the clickhouse migration record", all[released[ClickHouse]].Name, "rebuild it from PostgreSQL")
}

// An upgrade that stopped between the stores, or inside one, is finished by
// running it again.
func TestAnUpgradeThatStoppedIsResumedByRunningItAgain(t *testing.T) {
	stores := v040(t, rolledOut)
	ctx := t.Context()
	// The first run stopped inside PostgreSQL, after the policy conversion.
	conversion := slices.IndexFunc(must(List(Postgres)), func(m Migration) bool {
		return strings.HasSuffix(m.Name, "_replace_policy_pointers_with_assignments.sql")
	})
	if err := ApplyPostgresUpTo(ctx, stores.Postgres, conversion+1); err != nil {
		t.Fatalf("the run that stopped: %v", err)
	}
	// The second finished PostgreSQL and stopped before ClickHouse.
	if err := Upgrade(ctx, Stores{Postgres: stores.Postgres}); err != nil {
		t.Fatalf("the run that finished postgres: %v", err)
	}
	if got := len(recordedChecksums(t, stores.ClickHouse, ClickHouse)); got != released[ClickHouse] {
		t.Fatalf("clickhouse holds %d migrations before the rerun", got)
	}
	if err := Verify(ctx, stores); err == nil || !strings.Contains(err.Error(), "clickhouse is not at this build's schema") {
		t.Fatalf("the API must not start between the stores: %v", err)
	}
	if err := Upgrade(ctx, stores); err != nil {
		t.Fatalf("rerun: %v", err)
	}
	requireAtThisBuild(t, stores)
}

// An API left running may have read a month before the upgrade and record it
// as rebuilt after it, though ClickHouse lost what it wrote.
func TestAMonthRebuiltAcrossAnUpgradeIsRebuiltAgain(t *testing.T) {
	stores := v040(t, seeded)
	ctx := t.Context()
	if err := Upgrade(ctx, Stores{Postgres: stores.Postgres}); err != nil {
		t.Fatalf("upgrade postgres: %v", err)
	}
	if _, err := stores.Postgres.ExecContext(ctx, `
		INSERT INTO event_months (month, generation, projected_generation) VALUES ('2020-01-01', 4, 3)
	`); err != nil {
		t.Fatal(err)
	}
	if err := Upgrade(ctx, stores); err != nil {
		t.Fatalf("upgrade clickhouse: %v", err)
	}
	var due bool
	if err := stores.Postgres.QueryRowContext(ctx, `
		UPDATE event_months SET projected_generation = 4 WHERE month = '2020-01-01'
		RETURNING generation <> projected_generation
	`).Scan(&due); err != nil || !due {
		t.Fatalf("the month counts as rebuilt although ClickHouse was migrated since: %v (%v)", due, err)
	}
}

// A replica that starts while an upgrade is changing the installation says
// that it is not upgraded yet: it judges the stores by their records, and
// never reads, or waits for, what a migration has locked or taken away.
func TestAReplicaThatStartsDuringAnUpgradeSaysToRunIt(t *testing.T) {
	stores := v040(t, rolledOut)
	migrating, err := stores.Postgres.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = migrating.Rollback() }()
	// What the conversion of policy pointers does to the table its check reads.
	if _, err := migrating.ExecContext(t.Context(), `ALTER TABLE organizations DROP COLUMN policy_id, DROP COLUMN policy_version`); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if err := Verify(ctx, stores); err == nil || !strings.Contains(err.Error(), "run ohmyrasp-migrate first") {
		t.Fatalf("expected the replica to ask for the upgrade, got %v", err)
	}
}

// A preflight that meets an upgrade waits for it and reports what it left,
// never an installation that is part of one schema and part of the next.
func TestAPreflightWaitsForAnUpgradeToEnd(t *testing.T) {
	stores := v040(t, rolledOut)
	ctx := t.Context()
	type outcome struct {
		report Report
		err    error
	}
	reported := make(chan outcome, 1)
	err := locked(ctx, stores.Postgres, installationlock.Hold, func(conn *sql.Conn) error {
		go func() {
			report, err := Preflight(ctx, stores)
			reported <- outcome{report, err}
		}()
		for waiting := false; !waiting; time.Sleep(10 * time.Millisecond) {
			if err := conn.QueryRowContext(ctx, `
				SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE pg_backend_pid() = ANY (pg_blocking_pids(pid)))`).Scan(&waiting); err != nil {
				return err
			}
			select {
			case got := <-reported:
				return fmt.Errorf("the preflight reported beside the upgrade: %+v", got)
			default:
			}
		}
		return applyPostgresMigrations(ctx, conn, must(List(Postgres)))
	})
	if err != nil {
		t.Fatal(err)
	}
	got := <-reported
	if got.err != nil || len(got.report.Refusals) > 0 || len(got.report.Pending[Postgres]) > 0 {
		t.Fatalf("after the upgrade the preflight reports nothing left to migrate in postgres, got %+v, %v", got.report, got.err)
	}
}

func must[T any](value T, err error) T {
	if err != nil {
		panic(err)
	}
	return value
}

// A development database whose migrations were edited after it applied them
// holds an older schema than the build expects. It is refused loudly, by the
// migrator and by the API, instead of serving on it.
func TestADatabaseWhoseMigrationsWereEditedSinceIsRefused(t *testing.T) {
	stores := Stores{}
	stores.Postgres = pgtest.Empty(t)
	ctx := t.Context()
	if err := Upgrade(ctx, stores); err != nil {
		t.Fatal(err)
	}
	if err := Verify(ctx, stores); err != nil {
		t.Fatalf("a database this build migrated: %v", err)
	}
	// As if this migration had other text when the database applied it.
	edited := must(List(Postgres))[released[Postgres]].Name
	if _, err := stores.Postgres.ExecContext(ctx, `UPDATE schema_migrations SET checksum = repeat('0', 64) WHERE name = $1`, edited); err != nil {
		t.Fatal(err)
	}
	requireRefused(t, stores, "the postgres migration record", edited, "changed after this database applied them", "Drop this database, create it empty")
	var refused preflight.Refused
	if err := Verify(ctx, stores); !errors.As(err, &refused) {
		t.Fatalf("the API started on a database with an edited migration: %v", err)
	}
}

// What an installation holds that this build cannot carry over is refused by
// the check of the migration that would convert it, whichever it is.
func TestEveryConversionRefusesBeforeTheFirstWrite(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change string
		facts  []string
	}{
		{
			name:   "a second organization",
			change: `INSERT INTO organizations (id, name) VALUES ('org_two', 'Second')`,
			facts:  []string{"organization org_two", "an installation is one tenant"},
		},
		{
			// Under a case folding that is not Go's, v0.4.0 kept these as two
			// accounts; the citext of this database would refuse the second.
			name: "two accounts this build would sign in as one",
			change: `ALTER TABLE users DROP CONSTRAINT users_email_key;
				INSERT INTO users (id, organization_id, email, name, password_hash) VALUES ('usr_twin', 'org_default', 'ADMIN@ohmyrasp.local', 'Twin', 'x')`,
			facts: []string{"accounts usr_admin <admin@ohmyrasp.local>, usr_twin <ADMIN@ohmyrasp.local>", "differ only in letter case"},
		},
		{
			name: "a protection setting no release could have stored",
			change: `INSERT INTO application_settings (application_id, key, value, updated_by)
				VALUES ('app_default', 'protection.decision_model', '{"enabled": "yes"}', 'usr_admin')`,
			facts: []string{"setting protection.decision_model of application app_default", "cannot be carried over unchanged", "save this setting again"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stores := v040(t, seeded)
			if _, err := stores.Postgres.ExecContext(t.Context(), tc.change); err != nil {
				t.Fatal(err)
			}
			requireRefused(t, stores, tc.facts...)
		})
	}
}
