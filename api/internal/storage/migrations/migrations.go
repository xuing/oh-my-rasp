package migrations

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

//go:embed postgres/*.sql clickhouse/*.sql
var files embed.FS

type Dialect string

const (
	Postgres   Dialect = "postgres"
	ClickHouse Dialect = "clickhouse"

	// PostgresMigrationLockID is a deterministic advisory lock key ("ohmyrasp")
	// used to serialize concurrent migration runners (such as multi-replica
	// Kubernetes initContainers) across PostgreSQL and ClickHouse migrations.
	PostgresMigrationLockID int64 = 0x6f686d7972617370
)

type sqlExecutor interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

type Migration struct {
	Version int
	Name    string
	Path    string
	SQL     string
}

var migrationName = regexp.MustCompile(`^(\d{3})_[a-z0-9_]+\.sql$`)

func List(dialect Dialect) ([]Migration, error) {
	dir, err := directory(dialect)
	if err != nil {
		return nil, err
	}
	entries, err := fs.ReadDir(files, dir)
	if err != nil {
		return nil, err
	}
	migrations := make([]Migration, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		matches := migrationName.FindStringSubmatch(entry.Name())
		if len(matches) != 2 {
			return nil, fmt.Errorf("invalid migration name %q", entry.Name())
		}
		version, err := strconv.Atoi(matches[1])
		if err != nil {
			return nil, fmt.Errorf("parse migration version %q: %w", entry.Name(), err)
		}
		filePath := path.Join(dir, entry.Name())
		body, err := files.ReadFile(filePath)
		if err != nil {
			return nil, err
		}
		sqlText := strings.TrimSpace(string(body))
		if sqlText == "" {
			return nil, fmt.Errorf("migration %q is empty", filePath)
		}
		migrations = append(migrations, Migration{
			Version: version,
			Name:    entry.Name(),
			Path:    filePath,
			SQL:     sqlText,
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
	return migrations, nil
}

func Apply(ctx context.Context, db *sql.DB, dialect Dialect) error {
	if db == nil {
		return errors.New("database is required")
	}
	switch dialect {
	case Postgres:
		return withPostgresAdvisoryLock(ctx, db, func(conn *sql.Conn) error {
			return applyPostgres(ctx, conn)
		})
	case ClickHouse:
		return applyClickHouse(ctx, db)
	default:
		return fmt.Errorf("unsupported migration dialect %q", dialect)
	}
}

// ApplyAll coordinates PostgreSQL and ClickHouse migrations under a single
// PostgreSQL session advisory lock whenever postgresDB is non-nil, serializing
// concurrent initContainers across both databases.
func ApplyAll(ctx context.Context, postgresDB *sql.DB, migratePostgres bool, clickhouseDB *sql.DB, migrateClickHouse bool) error {
	if migratePostgres && postgresDB == nil {
		return errors.New("postgres database is required")
	}
	if migrateClickHouse && clickhouseDB == nil {
		return errors.New("clickhouse database is required")
	}
	if postgresDB != nil {
		return withPostgresAdvisoryLock(ctx, postgresDB, func(conn *sql.Conn) error {
			if migratePostgres {
				if err := applyPostgres(ctx, conn); err != nil {
					return fmt.Errorf("apply %s migrations: %w", Postgres, err)
				}
			}
			if migrateClickHouse {
				if err := applyClickHouse(ctx, clickhouseDB); err != nil {
					return fmt.Errorf("apply %s migrations: %w", ClickHouse, err)
				}
			}
			return nil
		})
	}
	if migrateClickHouse {
		if err := applyClickHouse(ctx, clickhouseDB); err != nil {
			return fmt.Errorf("apply %s migrations: %w", ClickHouse, err)
		}
	}
	return nil
}

func withPostgresAdvisoryLock(ctx context.Context, db *sql.DB, fn func(conn *sql.Conn) error) error {
	conn, err := db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("acquire postgres connection for migration lock: %w", err)
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, `SELECT pg_advisory_lock($1)`, PostgresMigrationLockID); err != nil {
		return fmt.Errorf("acquire postgres migration advisory lock: %w", err)
	}
	defer func() {
		unlockCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_, _ = conn.ExecContext(unlockCtx, `SELECT pg_advisory_unlock($1)`, PostgresMigrationLockID)
	}()
	return fn(conn)
}

// applyPostgres runs each pending migration and its schema_migrations record
// in one transaction, so a failed record leaves no half-applied schema behind
// for the next runner to trip over.
func applyPostgres(ctx context.Context, conn *sql.Conn) error {
	migrations, err := List(Postgres)
	if err != nil {
		return err
	}
	return applyPostgresMigrations(ctx, conn, migrations)
}

func applyPostgresMigrations(ctx context.Context, conn *sql.Conn, migrations []Migration) error {
	return applyPending(ctx, conn, Postgres, migrations, func(migration Migration) error {
		tx, err := conn.BeginTx(ctx, nil)
		if err != nil {
			return fmt.Errorf("begin %s: %w", migration.Path, err)
		}
		defer func() { _ = tx.Rollback() }()
		if err := runMigration(ctx, tx, Postgres, migration); err != nil {
			return err
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("commit %s: %w", migration.Path, err)
		}
		return nil
	})
}

// applyClickHouse runs statements one by one: ClickHouse has no transactional
// DDL, and its migrations are written to be re-runnable instead.
func applyClickHouse(ctx context.Context, db *sql.DB) error {
	migrations, err := List(ClickHouse)
	if err != nil {
		return err
	}
	return applyPending(ctx, db, ClickHouse, migrations, func(migration Migration) error {
		return runMigration(ctx, db, ClickHouse, migration)
	})
}

func applyPending(ctx context.Context, exec sqlExecutor, dialect Dialect, migrations []Migration, apply func(Migration) error) error {
	if err := ensureMigrationTable(ctx, exec, dialect); err != nil {
		return err
	}
	applied, err := appliedVersions(ctx, exec)
	if err != nil {
		return err
	}
	for _, migration := range migrations {
		if applied[migration.Version] {
			continue
		}
		if err := apply(migration); err != nil {
			return err
		}
	}
	return nil
}

func runMigration(ctx context.Context, exec sqlExecutor, dialect Dialect, migration Migration) error {
	started := time.Now().UTC()
	if _, err := exec.ExecContext(ctx, migration.SQL); err != nil {
		return fmt.Errorf("apply %s: %w", migration.Path, err)
	}
	if _, err := exec.ExecContext(ctx, recordMigrationStatement(dialect), migration.Version, migration.Name, time.Now().UTC(), time.Since(started).Milliseconds()); err != nil {
		return fmt.Errorf("record %s: %w", migration.Path, err)
	}
	return nil
}

func directory(dialect Dialect) (string, error) {
	switch dialect {
	case Postgres:
		return "postgres", nil
	case ClickHouse:
		return "clickhouse", nil
	default:
		return "", fmt.Errorf("unsupported migration dialect %q", dialect)
	}
}

func ensureMigrationTable(ctx context.Context, db sqlExecutor, dialect Dialect) error {
	statement := `CREATE TABLE IF NOT EXISTS schema_migrations (
		version INTEGER PRIMARY KEY,
		name TEXT NOT NULL,
		applied_at TIMESTAMPTZ NOT NULL DEFAULT now(),
		duration_ms BIGINT NOT NULL DEFAULT 0
	)`
	if dialect == ClickHouse {
		statement = `CREATE TABLE IF NOT EXISTS schema_migrations (
			version UInt32,
			name String,
			applied_at DateTime64(3, 'UTC'),
			duration_ms Int64
		) ENGINE = MergeTree
		ORDER BY version`
	}
	_, err := db.ExecContext(ctx, statement)
	return err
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

func recordMigrationStatement(dialect Dialect) string {
	if dialect == Postgres {
		return `INSERT INTO schema_migrations (version, name, applied_at, duration_ms) VALUES ($1, $2, $3, $4)`
	}
	return `INSERT INTO schema_migrations (version, name, applied_at, duration_ms) VALUES (?, ?, ?, ?)`
}
