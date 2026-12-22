package migrations

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"embed"
	"encoding/hex"
	"fmt"
	"io/fs"
	"log/slog"
	"path"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/ohmyrasp/control-plane/internal/storage/installationlock"
	"github.com/ohmyrasp/control-plane/internal/storage/migrations/legacypolicy"
	"github.com/ohmyrasp/control-plane/internal/storage/migrations/legacysettings"
	"github.com/ohmyrasp/control-plane/internal/storage/migrations/preflight"
)

//go:embed postgres/*.sql
var files embed.FS

const directory = "postgres"

type sqlExecutor interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// Migration is one version of the schema: its SQL and, for a migration that
// converts what an installation holds, the Go half of the conversion.
type Migration struct {
	Version int
	Name    string
	Path    string
	SQL     string
	// Checksum identifies the SQL. It is recorded when the migration is
	// applied, and a database whose record differs is refused.
	Checksum string
	// Check reports what the migration cannot carry over unchanged.
	Check Check
	// Step converts what the SQL cannot state exactly.
	Step Step
}

// Check reads an installation and reports what its migration cannot carry
// over so that every agent goes on doing what it did. It writes nothing. It
// runs twice: with every other pending check before an upgrade's first write,
// on the installation as the last release left it, and again as the first
// thing in its migration's transaction. So a check reads only what no
// migration between the last release and its own changes.
type Check func(ctx context.Context, db preflight.Reader) ([]preflight.Refusal, error)

// Step is the Go half of a migration. It runs in the migration's
// transaction, after the migration's SQL and before its record. A step that
// meets what its check refuses returns preflight.Refused, which undoes the
// migration.
type Step func(ctx context.Context, tx *sql.Tx) error

// conversion is the Go half of a migration: either part may be absent.
type conversion struct {
	check Check
	step  Step
}

// conversions are keyed by the name of the migration they belong to
// without its number, which merges renumber.
var conversions = map[string]conversion{
	"replace_policy_pointers_with_assignments":            {legacypolicy.Check, legacypolicy.Convert},
	"convert_application_settings_to_protection_settings": {legacysettings.Check, legacysettings.Convert},
	"make_the_installation_the_tenant":                    {check: oneTenant},
	"store_account_keys":                                  {check: oneAccountPerKey},
}

var migrationName = regexp.MustCompile(`^(\d{3})_([a-z0-9_]+)\.sql$`)

// List returns every migration, in order.
func List() ([]Migration, error) {
	entries, err := fs.ReadDir(files, directory)
	if err != nil {
		return nil, err
	}
	migrations := make([]Migration, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		matches := migrationName.FindStringSubmatch(entry.Name())
		if len(matches) != 3 {
			return nil, fmt.Errorf("invalid migration name %q", entry.Name())
		}
		version, err := strconv.Atoi(matches[1])
		if err != nil {
			return nil, fmt.Errorf("parse migration version %q: %w", entry.Name(), err)
		}
		filePath := path.Join(directory, entry.Name())
		body, err := files.ReadFile(filePath)
		if err != nil {
			return nil, err
		}
		sqlText := strings.TrimSpace(string(body))
		if sqlText == "" {
			return nil, fmt.Errorf("migration %q is empty", filePath)
		}
		sum := sha256.Sum256([]byte(sqlText))
		migrations = append(migrations, Migration{
			Version:  version,
			Name:     entry.Name(),
			Path:     filePath,
			SQL:      sqlText,
			Checksum: hex.EncodeToString(sum[:]),
			Check:    conversions[matches[2]].check,
			Step:     conversions[matches[2]].step,
		})
	}
	sort.Slice(migrations, func(i, j int) bool {
		return migrations[i].Version < migrations[j].Version
	})
	for i, migration := range migrations {
		expected := i + 1
		if migration.Version != expected {
			return nil, fmt.Errorf("migration %q has version %03d, expected %03d", migration.Name, migration.Version, expected)
		}
	}
	for name := range conversions {
		if !slices.ContainsFunc(migrations, func(m Migration) bool { return m.Name[len("000_"):] == name+".sql" }) {
			return nil, fmt.Errorf("migration conversion %q has no migration of that name", name)
		}
	}
	return migrations, nil
}

// Latest is the version ApplyUpTo takes to apply every migration.
const Latest = int(^uint(0) >> 1)

// ApplyUpTo applies the pending migrations up to and including version, under
// the installation lock, with each migration's own check but without the
// checks an upgrade runs first: for tests and tools that build a database as
// some version left it.
func ApplyUpTo(ctx context.Context, db *sql.DB, version int) error {
	all, err := List()
	if err != nil {
		return err
	}
	return locked(ctx, db, installationlock.Hold, func(conn *sql.Conn) error {
		return applyMigrations(ctx, conn, upTo(all, version))
	})
}

func upTo(all []Migration, version int) []Migration {
	end := slices.IndexFunc(all, func(m Migration) bool { return m.Version > version })
	if end < 0 {
		end = len(all)
	}
	return all[:end]
}

// applyMigrations runs each pending migration, its check, its step and its
// schema_migrations record in one transaction, so a refusal or a failed record
// leaves no half-applied schema behind for the next run to trip over.
//
// Every migration transaction is READ COMMITTED whatever the session's default
// isolation: a migration that waits for a lock must see, after the wait, the
// rows its holder committed, and a snapshot taken at the first statement would
// not.
func applyMigrations(ctx context.Context, conn *sql.Conn, migrations []Migration) error {
	if err := ensureMigrationTable(ctx, conn); err != nil {
		return err
	}
	applied, err := appliedVersions(ctx, conn)
	if err != nil {
		return err
	}
	for _, migration := range migrations {
		if applied[migration.Version] {
			continue
		}
		slog.InfoContext(ctx, "applying migration", "migration", migration.Path)
		if err := apply(ctx, conn, migration); err != nil {
			return err
		}
	}
	return nil
}

func apply(ctx context.Context, conn *sql.Conn, migration Migration) error {
	started := time.Now().UTC()
	tx, err := conn.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return fmt.Errorf("begin %s: %w", migration.Path, err)
	}
	defer func() { _ = tx.Rollback() }()
	if migration.Check != nil {
		refusals, err := migration.Check(ctx, tx)
		if err != nil {
			return fmt.Errorf("check %s: %w", migration.Path, err)
		}
		if len(refusals) > 0 {
			return fmt.Errorf("apply %s: %w", migration.Path, preflight.Refused(refusals))
		}
	}
	if _, err := tx.ExecContext(ctx, migration.SQL); err != nil {
		return fmt.Errorf("apply %s: %w", migration.Path, err)
	}
	if migration.Step != nil {
		if err := migration.Step(ctx, tx); err != nil {
			return fmt.Errorf("apply %s: %w", migration.Path, err)
		}
	}
	if err := recordMigration(ctx, tx, migration, started); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit %s: %w", migration.Path, err)
	}
	return nil
}

func recordMigration(ctx context.Context, exec sqlExecutor, migration Migration, started time.Time) error {
	if _, err := exec.ExecContext(ctx, `INSERT INTO schema_migrations (version, name, applied_at, duration_ms, checksum) VALUES ($1, $2, $3, $4, NULLIF($5, ''))`, migration.Version, migration.Name, time.Now().UTC(), time.Since(started).Milliseconds(), migration.Checksum); err != nil {
		return fmt.Errorf("record %s: %w", migration.Path, err)
	}
	return nil
}

// ensureMigrationTable creates the record of applied migrations, or gives the
// record of a release that kept none a place for checksums: a NULL checksum
// marks a migration applied before they were recorded.
func ensureMigrationTable(ctx context.Context, db sqlExecutor) error {
	for _, statement := range []string{`CREATE TABLE IF NOT EXISTS schema_migrations (
		version INTEGER PRIMARY KEY,
		name TEXT NOT NULL,
		applied_at TIMESTAMPTZ NOT NULL DEFAULT now(),
		duration_ms BIGINT NOT NULL DEFAULT 0,
		checksum TEXT
	)`, `ALTER TABLE schema_migrations ADD COLUMN IF NOT EXISTS checksum TEXT`} {
		if _, err := db.ExecContext(ctx, statement); err != nil {
			return fmt.Errorf("prepare the migration record: %w", err)
		}
	}
	return nil
}

func appliedVersions(ctx context.Context, db sqlExecutor) (map[int]bool, error) {
	rows, err := db.QueryContext(ctx, `SELECT version FROM schema_migrations`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	applied := map[int]bool{}
	for rows.Next() {
		var version int
		if err := rows.Scan(&version); err != nil {
			return nil, err
		}
		applied[version] = true
	}
	return applied, rows.Err()
}
