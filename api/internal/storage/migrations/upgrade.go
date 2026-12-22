package migrations

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/storage/installationlock"
	"github.com/ohmyrasp/control-plane/internal/storage/migrations/preflight"
)

// An upgrade leaves every agent doing what it did, or refuses before it
// writes. It has three parts, in this order, under the installation lock that
// every write of the API to PostgreSQL also takes:
//
//  1. Read both stores and judge them. Each store's record of its migrations
//     must be one this build can stand on (judge), and every pending
//     migration's check must find nothing it cannot carry over. Any refusal
//     ends the upgrade here, with nothing written to either store.
//  2. Upgrade PostgreSQL, the record: each migration in its own transaction.
//  3. Upgrade ClickHouse, a projection of it.
//
// A run that stops in part 2 or 3 is resumed by running it again: each
// PostgreSQL migration commits with its record or not at all, ClickHouse
// migrations are re-runnable, and part 1 judges what is there, not what the
// earlier run meant to do.
//
// The wait for the lock is bounded (lockWait) and the rest is not: how long a
// migration runs grows with what the installation holds, so any limit is one
// some installation cannot be upgraded within. The log names each migration
// as it starts.

// Stores are the databases of one installation. ClickHouse is nil for an
// installation without analytics.
type Stores struct {
	Postgres   *sql.DB
	ClickHouse *sql.DB
}

// lastRelease is the release whose installations this build upgrades, and
// released is the last migration it shipped for each store. Migrations up to
// there are immutable (released_test.go pins them); later ones are edited in
// place until they ship. Both move when a release is cut.
const lastRelease = "v0.4.0"

var released = map[Dialect]int{Postgres: 37, ClickHouse: 8}

// lockWait bounds the wait for the installation lock. A write of the API holds
// it for moments, so one that outlasts this is another upgrade or a session
// that is stuck; giving up lets the writes queued behind this wait go on.
const lockWait = 30 * time.Second

// locked runs fn on a connection that holds the installation lock, taken by
// hold.
func locked(ctx context.Context, postgres *sql.DB, hold func(context.Context, *sql.Conn, time.Duration) (func(), error), fn func(*sql.Conn) error) error {
	if postgres == nil {
		return errors.New("postgres database is required")
	}
	conn, err := postgres.Conn(ctx)
	if err != nil {
		return fmt.Errorf("acquire a postgres connection: %w", err)
	}
	defer conn.Close()
	release, err := hold(ctx, conn, lockWait)
	if err != nil {
		return err
	}
	defer release()
	return fn(conn)
}

// Upgrade brings the stores to this build's schema, or returns
// preflight.Refused having written nothing.
func Upgrade(ctx context.Context, stores Stores) error {
	return locked(ctx, stores.Postgres, installationlock.Hold, func(conn *sql.Conn) error {
		plan, err := inspect(ctx, conn, stores.ClickHouse)
		if err != nil {
			return err
		}
		if len(plan.refusals) > 0 {
			return fmt.Errorf("the upgrade wrote nothing: %w", preflight.Refused(plan.refusals))
		}
		if err := plan.postgres.recordReleased(ctx, conn); err != nil {
			return err
		}
		if err := applyPostgresMigrations(ctx, conn, plan.postgres.pending); err != nil {
			return err
		}
		if stores.ClickHouse == nil {
			return nil
		}
		if err := plan.clickhouse.recordReleased(ctx, stores.ClickHouse); err != nil {
			return err
		}
		return applyClickHouseMigrations(ctx, stores.ClickHouse, plan.clickhouse.pending, func() error {
			return dueEveryMonth(ctx, conn)
		})
	})
}

// dueEveryMonth has every month of events rebuilt in ClickHouse. An API left
// running rebuilds a month without the installation lock and takes the lock
// only to record the generation it read. What it wrote may be gone with the
// table a migration replaced, so that generation must no longer be the
// month's when the upgrade lets the record through.
func dueEveryMonth(ctx context.Context, conn *sql.Conn) error {
	_, err := conn.ExecContext(ctx, `UPDATE event_months SET generation = generation + 1`)
	return err
}

// Verify reports whether the stores are exactly what this build's migrations
// leave, and writes nothing. The API serves no other schema. The stores'
// records of their migrations are the whole answer, so it reads nothing else
// and needs no lock: what an unfinished upgrade is changing, it never sees.
func Verify(ctx context.Context, stores Stores) error {
	if stores.Postgres == nil {
		return errors.New("postgres database is required")
	}
	plan, err := judgeStores(ctx, stores.Postgres, stores.ClickHouse)
	if err != nil {
		return err
	}
	if len(plan.refusals) > 0 {
		return fmt.Errorf("this build cannot run on these stores, and upgrading them would be %w", preflight.Refused(plan.refusals))
	}
	for _, store := range []storePlan{plan.postgres, plan.clickhouse} {
		if behind := len(store.unrecorded) + len(store.pending); behind > 0 {
			return fmt.Errorf("%s is not at this build's schema (%d migrations to apply or record): run ohmyrasp-migrate first", store.dialect, behind)
		}
	}
	return nil
}

// Report is what an upgrade would do: the migrations it would apply to each
// store, or why it would refuse.
type Report struct {
	Pending  map[Dialect][]string `json:"pending"`
	Refusals []preflight.Refusal  `json:"refusals"`
}

// Preflight reads the stores as Upgrade does before its first write, and
// writes nothing. It holds the installation lock beside the API's agents, so
// it describes the stores while the API still serves, and never while an
// upgrade is changing them.
func Preflight(ctx context.Context, stores Stores) (Report, error) {
	var plan plan
	err := locked(ctx, stores.Postgres, installationlock.HoldShared, func(conn *sql.Conn) (err error) {
		plan, err = inspect(ctx, conn, stores.ClickHouse)
		return err
	})
	if err != nil {
		return Report{}, err
	}
	report := Report{Pending: map[Dialect][]string{}, Refusals: plan.refusals}
	if report.Refusals == nil {
		report.Refusals = []preflight.Refusal{}
	}
	for _, store := range []storePlan{plan.postgres, plan.clickhouse} {
		if store.dialect == "" {
			continue
		}
		names := []string{}
		for _, migration := range store.pending {
			names = append(names, migration.Name)
		}
		report.Pending[store.dialect] = names
	}
	return report, nil
}

// plan is what an upgrade would do to an installation, worked out by reading
// alone.
type plan struct {
	postgres   storePlan
	clickhouse storePlan // the zero plan without ClickHouse
	refusals   []preflight.Refusal
}

type storePlan struct {
	dialect Dialect
	// empty is a store that records no migration: it holds nothing an
	// upgrade could fail to carry over.
	empty bool
	// unrecorded are migrations a release applied before checksums were
	// recorded. They are released, so their checksums are this build's, and
	// an upgrade records them first.
	unrecorded []Migration
	pending    []Migration
}

// inspect works out the plan and runs the check of every migration it would
// apply. The caller holds the installation lock on conn. PostgreSQL is read in
// one read-only snapshot, so nothing a check runs can write and every check
// sees the same installation.
func inspect(ctx context.Context, conn *sql.Conn, clickhouse *sql.DB) (plan, error) {
	tx, err := conn.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return plan{}, fmt.Errorf("begin the postgres preflight: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	out, err := judgeStores(ctx, tx, clickhouse)
	if err != nil || out.postgres.empty {
		return out, err
	}
	for _, migration := range out.postgres.pending {
		if migration.Check == nil {
			continue
		}
		refusals, err := migration.Check(ctx, tx)
		if err != nil {
			return plan{}, fmt.Errorf("check %s: %w", migration.Path, err)
		}
		out.refusals = append(out.refusals, refusals...)
	}
	return out, nil
}

// judgeStores judges the record each store keeps of its migrations.
func judgeStores(ctx context.Context, postgres preflight.Reader, clickhouse *sql.DB) (out plan, err error) {
	if out.postgres, err = out.judgeStore(ctx, postgres, Postgres); err != nil || clickhouse == nil {
		return out, err
	}
	out.clickhouse, err = out.judgeStore(ctx, clickhouse, ClickHouse)
	return out, err
}

func (p *plan) judgeStore(ctx context.Context, db preflight.Reader, dialect Dialect) (storePlan, error) {
	all, err := List(dialect)
	if err != nil {
		return storePlan{}, err
	}
	history, err := readHistory(ctx, db, dialect)
	if err != nil {
		return storePlan{}, fmt.Errorf("read the %s migration record: %w", dialect, err)
	}
	store, refusals := judge(dialect, all, history)
	p.refusals = append(p.refusals, refusals...)
	return store, nil
}

// applied is one migration a store records. Its checksum is "" when it was
// applied before checksums were recorded.
type applied struct {
	version  int
	name     string
	checksum string
}

// readHistory reads a store's record of its migrations: nothing for a store
// that has none yet. It looks for the record in the installation's own schema
// or database only, where the migrator would create it.
func readHistory(ctx context.Context, db preflight.Reader, dialect Dialect) ([]applied, error) {
	columns := `SELECT column_name FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = 'schema_migrations'`
	if dialect == ClickHouse {
		columns = `SELECT name FROM system.columns WHERE database = currentDatabase() AND table = 'schema_migrations'`
	}
	names, err := scanAll(ctx, db, columns, func(rows *sql.Rows) (name string, err error) { return name, rows.Scan(&name) })
	if err != nil || len(names) == 0 {
		return nil, err
	}
	// ClickHouse has no key to keep a version to one row, so a version reads
	// as one whatever a run without the lock left.
	checksum := map[Dialect]string{Postgres: `''`, ClickHouse: `''`}
	if slices.Contains(names, "checksum") {
		checksum = map[Dialect]string{Postgres: `COALESCE(checksum, '')`, ClickHouse: `max(checksum)`}
	}
	query := `SELECT version, name, ` + checksum[dialect] + ` FROM schema_migrations ORDER BY version`
	if dialect == ClickHouse {
		query = `SELECT version, any(name), ` + checksum[dialect] + ` FROM schema_migrations GROUP BY version ORDER BY version`
	}
	return scanAll(ctx, db, query, func(rows *sql.Rows) (row applied, err error) {
		return row, rows.Scan(&row.version, &row.name, &row.checksum)
	})
}

func scanAll[T any](ctx context.Context, db preflight.Reader, query string, scan func(*sql.Rows) (T, error)) ([]T, error) {
	rows, err := db.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []T
	for rows.Next() {
		row, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

// judge decides what an upgrade does to a store from its record, or why this
// build cannot stand on it. A record this build accepts is one of:
//
//   - none: an empty store, which gets every migration;
//   - the last release's, complete, with or without checksums;
//   - a record whose every migration after the release has this build's
//     checksum, which is this line of development.
//
// Everything else is refused: a record whose applied text cannot be known
// would otherwise run on a schema nobody can name.
func judge(dialect Dialect, all []Migration, history []applied) (storePlan, []preflight.Refusal) {
	store := storePlan{dialect: dialect}
	if len(history) == 0 {
		store.empty, store.pending = true, all
		return store, nil
	}
	refuse := func(problem, remedy string) (storePlan, []preflight.Refusal) {
		return storePlan{dialect: dialect}, []preflight.Refusal{{
			Subject: fmt.Sprintf("the %s migration record", dialect), Problem: problem, Remedy: remedy,
		}}
	}
	rebuild := "Drop this database, create it empty and run ohmyrasp-migrate, or restore a backup taken on release " + lastRelease + " and upgrade that."
	if dialect == ClickHouse {
		rebuild = "Drop this database, create it empty, run ohmyrasp-migrate, and rebuild it from PostgreSQL (deploy/restore, docs/runbooks/backup-restore.md)."
	}
	var unverified, edited []string
	for i, row := range history {
		switch {
		case row.version != i+1:
			return refuse(fmt.Sprintf("it holds version %03d where version %03d belongs, so it is not a sequence a migrator wrote", row.version, i+1), rebuild)
		case i >= len(all):
			return refuse(fmt.Sprintf("it holds %s, and this build ends at %s: a newer build migrated this database", row.name, all[len(all)-1].Name),
				"Run the build that migrated it, or a newer one.")
		case row.name != all[i].Name:
			return refuse(fmt.Sprintf("its version %03d is %s, and this build's is %s: another line of development migrated this database", row.version, row.name, all[i].Name), rebuild)
		case row.checksum == "" && row.version > released[dialect]:
			unverified = append(unverified, row.name)
		case row.checksum == "":
			store.unrecorded = append(store.unrecorded, all[i])
		case row.checksum != all[i].Checksum:
			edited = append(edited, row.name)
		}
	}
	switch {
	case len(edited) > 0:
		return refuse("these migrations changed after this database applied them, so it holds an older schema than this build expects: "+strings.Join(edited, ", "), rebuild)
	case len(unverified) > 0:
		return refuse("it applied migrations that no release shipped before checksums were recorded, so what they did to this database cannot be known: "+strings.Join(unverified, ", "), rebuild)
	case len(history) < released[dialect]:
		return refuse(fmt.Sprintf("it stops at %s, before the last migration of release %s (%s): the checks that keep agents doing what they did read an installation as that release left it",
			history[len(history)-1].name, lastRelease, all[released[dialect]-1].Name),
			"Upgrade this installation to release "+lastRelease+" first, then to this build.")
	}
	store.pending = all[len(history):]
	return store, nil
}

// recordReleased gives the store's record a place for checksums and records
// those of the migrations a release applied without one.
func (s storePlan) recordReleased(ctx context.Context, db sqlExecutor) error {
	if len(s.unrecorded) == 0 {
		return nil
	}
	if err := ensureMigrationTable(ctx, db, s.dialect); err != nil {
		return err
	}
	for _, migration := range s.unrecorded {
		var err error
		if s.dialect == Postgres {
			_, err = db.ExecContext(ctx, `UPDATE schema_migrations SET checksum = $2 WHERE version = $1 AND checksum IS NULL`, migration.Version, migration.Checksum)
		} else {
			// A mutation takes no bound parameters; both values are this
			// build's own: a number and a hexadecimal digest.
			_, err = db.ExecContext(ctx, fmt.Sprintf(`ALTER TABLE schema_migrations UPDATE checksum = '%s' WHERE version = %d AND checksum = '' SETTINGS mutations_sync = 2`,
				migration.Checksum, migration.Version))
		}
		if err != nil {
			return fmt.Errorf("record the checksum of %s: %w", migration.Path, err)
		}
	}
	return nil
}

// oneAccountPerKey is the check of the migration that names accounts by their
// key (control.AccountKey). Releases named them by the database's case
// folding, which need not agree with Go's, so a database can hold two
// accounts of one key; which of them is the account is the operator's choice.
func oneAccountPerKey(ctx context.Context, db preflight.Reader) ([]preflight.Refusal, error) {
	type account struct{ id, email string }
	accounts, err := scanAll(ctx, db, `SELECT id, email FROM users ORDER BY id`,
		func(rows *sql.Rows) (a account, err error) { return a, rows.Scan(&a.id, &a.email) })
	if err != nil {
		return nil, fmt.Errorf("read accounts: %w", err)
	}
	var order []string
	holders := map[string][]string{}
	for _, a := range accounts {
		key, named := control.AccountKey(a.email)
		if !named {
			continue // it cannot sign in, before or after
		}
		if holders[key] == nil {
			order = append(order, key)
		}
		holders[key] = append(holders[key], a.id+" <"+a.email+">")
	}
	var refusals []preflight.Refusal
	for _, key := range order {
		if len(holders[key]) > 1 {
			refusals = append(refusals, preflight.Refusal{
				Subject: "accounts " + strings.Join(holders[key], ", "),
				Problem: fmt.Sprintf("their emails differ only in letter case, and this build signs both in as %q", key),
				Remedy:  "Delete all but one of them, or give all but one another email (UPDATE users SET email = ... WHERE id = ...), then upgrade.",
			})
		}
	}
	return refusals, nil
}

// oneTenant is the check of the migration that makes the installation the
// tenant: every release wrote one organization, org_default, and the rows of
// any other would silently merge into it.
func oneTenant(ctx context.Context, db preflight.Reader) ([]preflight.Refusal, error) {
	ids, err := scanAll(ctx, db, `SELECT id FROM organizations WHERE id <> 'org_default' ORDER BY id`,
		func(rows *sql.Rows) (id string, err error) { return id, rows.Scan(&id) })
	if err != nil {
		return nil, fmt.Errorf("read organizations: %w", err)
	}
	var refusals []preflight.Refusal
	for _, id := range ids {
		refusals = append(refusals, preflight.Refusal{
			Subject: "organization " + id,
			Problem: "an installation is one tenant, and this database holds an organization other than org_default, whose data cannot be merged into it automatically",
			Remedy:  "Move that organization's data to an installation of its own, delete it here, and upgrade again.",
		})
	}
	return refusals, nil
}
