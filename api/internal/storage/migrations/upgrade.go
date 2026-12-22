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
// writes. It has two parts, in this order, under the installation lock that
// every write of the API also takes:
//
//  1. Read the database and judge it. Its record of its migrations must be one
//     this build can stand on (judge), and every pending migration's check
//     must find nothing it cannot carry over. Any refusal ends the upgrade
//     here, with nothing written.
//  2. Apply each pending migration in its own transaction.
//
// A run that stops in part 2 is resumed by running it again: each migration
// commits with its record or not at all, and part 1 judges what is there, not
// what the earlier run meant to do.
//
// The wait for the lock is bounded (lockWait) and the rest is not: how long a
// migration runs grows with what the installation holds, so any limit is one
// some installation cannot be upgraded within. The log names each migration
// as it starts.

// lastRelease is the oldest release whose installations this build upgrades,
// and released is the last migration it shipped. Both move when a build stops
// upgrading that release. testdata/released.sha256 pins what the newest
// release shipped; a later migration is edited in place until it ships.
const (
	lastRelease = "v0.4.0"
	released    = 37
)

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

// Upgrade brings the database to this build's schema, or returns
// preflight.Refused having written nothing.
func Upgrade(ctx context.Context, db *sql.DB) error {
	return locked(ctx, db, installationlock.Hold, func(conn *sql.Conn) error {
		plan, err := inspect(ctx, conn)
		if err != nil {
			return err
		}
		if len(plan.refusals) > 0 {
			return fmt.Errorf("the upgrade wrote nothing: %w", preflight.Refused(plan.refusals))
		}
		if err := plan.recordReleased(ctx, conn); err != nil {
			return err
		}
		return applyMigrations(ctx, conn, plan.pending)
	})
}

// Verify reports whether the database is exactly what this build's migrations
// leave, and writes nothing. The API serves no other schema. The record of
// migrations is the whole answer, so it reads nothing else and needs no lock:
// what an unfinished upgrade is changing, it never sees.
func Verify(ctx context.Context, db *sql.DB) error {
	if db == nil {
		return errors.New("postgres database is required")
	}
	plan, err := judgeDatabase(ctx, db)
	if err != nil {
		return err
	}
	if len(plan.refusals) > 0 {
		return fmt.Errorf("this build cannot run on this database, and upgrading it would be %w", preflight.Refused(plan.refusals))
	}
	if behind := len(plan.unrecorded) + len(plan.pending); behind > 0 {
		return fmt.Errorf("the database is not at this build's schema (%d migrations to apply or record): run ohmyrasp-migrate first", behind)
	}
	return nil
}

// Report is what an upgrade would do: the migrations it would apply, or why
// it would refuse.
type Report struct {
	Pending  []string            `json:"pending"`
	Refusals []preflight.Refusal `json:"refusals"`
}

// Preflight reads the database as Upgrade does before its first write, and
// writes nothing. It holds the installation lock beside the API's agents, so
// it describes the database while the API still serves, and never while an
// upgrade is changing it.
func Preflight(ctx context.Context, db *sql.DB) (Report, error) {
	report := Report{Pending: []string{}, Refusals: []preflight.Refusal{}}
	err := locked(ctx, db, installationlock.HoldShared, func(conn *sql.Conn) error {
		plan, err := inspect(ctx, conn)
		if err != nil {
			return err
		}
		for _, migration := range plan.pending {
			report.Pending = append(report.Pending, migration.Name)
		}
		report.Refusals = append(report.Refusals, plan.refusals...)
		return nil
	})
	if err != nil {
		return Report{}, err
	}
	return report, nil
}

// plan is what an upgrade would do to an installation, worked out by reading
// alone.
type plan struct {
	// empty is a database that records no migration: it holds nothing an
	// upgrade could fail to carry over.
	empty bool
	// unrecorded are migrations a release applied before checksums were
	// recorded. They are released, so their checksums are this build's, and
	// an upgrade records them first.
	unrecorded []Migration
	pending    []Migration
	refusals   []preflight.Refusal
}

// inspect works out the plan and runs the check of every migration it would
// apply. The caller holds the installation lock on conn. The database is read
// in one read-only snapshot, so nothing a check runs can write and every check
// sees the same installation.
func inspect(ctx context.Context, conn *sql.Conn) (plan, error) {
	tx, err := conn.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return plan{}, fmt.Errorf("begin the preflight: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	out, err := judgeDatabase(ctx, tx)
	if err != nil || out.empty {
		return out, err
	}
	for _, migration := range out.pending {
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

// judgeDatabase judges the record the database keeps of its migrations.
func judgeDatabase(ctx context.Context, db preflight.Reader) (plan, error) {
	all, err := List()
	if err != nil {
		return plan{}, err
	}
	history, err := readHistory(ctx, db)
	if err != nil {
		return plan{}, fmt.Errorf("read the migration record: %w", err)
	}
	return judge(all, history), nil
}

// applied is one migration the database records. Its checksum is "" when it was
// applied before checksums were recorded.
type applied struct {
	version  int
	name     string
	checksum string
}

// readHistory reads the record of migrations: nothing for a database that has
// none yet. It looks for the record in the installation's own schema only,
// where the migrator would create it.
func readHistory(ctx context.Context, db preflight.Reader) ([]applied, error) {
	columns, err := scanAll(ctx, db, `SELECT column_name FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = 'schema_migrations'`,
		func(rows *sql.Rows) (name string, err error) { return name, rows.Scan(&name) })
	if err != nil || len(columns) == 0 {
		return nil, err
	}
	checksum := `''`
	if slices.Contains(columns, "checksum") {
		checksum = `COALESCE(checksum, '')`
	}
	return scanAll(ctx, db, `SELECT version, name, `+checksum+` FROM schema_migrations ORDER BY version`, func(rows *sql.Rows) (row applied, err error) {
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

// judge decides what an upgrade does to a database from its record, or why
// this build cannot stand on it. A record this build accepts is one of:
//
//   - none: an empty database, which gets every migration;
//   - the last release's, complete, with or without checksums;
//   - a record whose every migration after the release has this build's
//     checksum, which is this line of development.
//
// Everything else is refused: a record whose applied text cannot be known
// would otherwise run on a schema nobody can name.
func judge(all []Migration, history []applied) plan {
	if len(history) == 0 {
		return plan{empty: true, pending: all}
	}
	refuse := func(problem, remedy string) plan {
		return plan{refusals: []preflight.Refusal{{Subject: "the migration record", Problem: problem, Remedy: remedy}}}
	}
	const rebuild = "Drop this database, create it empty and run ohmyrasp-migrate, or restore a backup taken on release " + lastRelease + " and upgrade that."
	var out plan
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
		case row.checksum == "" && row.version > released:
			unverified = append(unverified, row.name)
		case row.checksum == "":
			out.unrecorded = append(out.unrecorded, all[i])
		case row.checksum != all[i].Checksum:
			edited = append(edited, row.name)
		}
	}
	switch {
	case len(edited) > 0:
		return refuse("these migrations changed after this database applied them, so it holds an older schema than this build expects: "+strings.Join(edited, ", "), rebuild)
	case len(unverified) > 0:
		return refuse("it applied migrations that no release shipped before checksums were recorded, so what they did to this database cannot be known: "+strings.Join(unverified, ", "), rebuild)
	case len(history) < released:
		return refuse(fmt.Sprintf("it stops at %s, before the last migration of release %s (%s): the checks that keep agents doing what they did read an installation as that release left it",
			history[len(history)-1].name, lastRelease, all[released-1].Name),
			"Upgrade this installation to release "+lastRelease+" first, then to this build.")
	}
	out.pending = all[len(history):]
	return out
}

// recordReleased gives the record a place for checksums and records those of
// the migrations a release applied without one.
func (p plan) recordReleased(ctx context.Context, db sqlExecutor) error {
	if len(p.unrecorded) == 0 {
		return nil
	}
	if err := ensureMigrationTable(ctx, db); err != nil {
		return err
	}
	for _, migration := range p.unrecorded {
		if _, err := db.ExecContext(ctx, `UPDATE schema_migrations SET checksum = $2 WHERE version = $1 AND checksum IS NULL`, migration.Version, migration.Checksum); err != nil {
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
