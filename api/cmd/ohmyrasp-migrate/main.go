package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"time"

	_ "github.com/ClickHouse/clickhouse-go/v2"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/ohmyrasp/control-plane/internal/storage/migrations"
	"github.com/ohmyrasp/control-plane/internal/storage/migrations/legacysettings"
)

func main() {
	var postgresDSN string
	var clickhouseDSN string
	var skipPostgres bool
	var skipClickHouse bool
	var timeout time.Duration
	var previewSettings bool

	flag.StringVar(&postgresDSN, "postgres-dsn", env("OHMYRASP_POSTGRES_DSN", ""), "PostgreSQL DSN")
	flag.StringVar(&clickhouseDSN, "clickhouse-dsn", env("OHMYRASP_CLICKHOUSE_DSN", ""), "ClickHouse DSN")
	flag.BoolVar(&skipPostgres, "skip-postgres", false, "skip PostgreSQL migrations")
	flag.BoolVar(&skipClickHouse, "skip-clickhouse", false, "skip ClickHouse migrations")
	flag.DurationVar(&timeout, "timeout", 30*time.Second, "migration timeout")
	flag.BoolVar(&previewSettings, "preview-settings", false, "list, one JSON object a line, the legacy settings the settings upgrade (migration 040) leaves out, and exit without migrating")
	flag.Parse()

	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	if previewSettings {
		if postgresDSN == "" {
			exit(errors.New("postgres DSN is required for -preview-settings"))
		}
		db := openAndPing(ctx, "pgx", postgresDSN, migrations.Postgres)
		defer db.Close()
		skipped, err := legacysettings.Preview(ctx, db)
		if err != nil {
			exit(fmt.Errorf("preview the settings upgrade: %w", err))
		}
		encoder := json.NewEncoder(os.Stdout)
		for _, row := range skipped {
			if err := encoder.Encode(row); err != nil {
				exit(err)
			}
		}
		return
	}

	var pgDB *sql.DB
	if !skipPostgres || postgresDSN != "" {
		if !skipPostgres && postgresDSN == "" {
			exit(errors.New("postgres DSN is required unless -skip-postgres is set"))
		}
		if postgresDSN != "" {
			pgDB = openAndPing(ctx, "pgx", postgresDSN, migrations.Postgres)
			defer pgDB.Close()
		}
	}
	var chDB *sql.DB
	if !skipClickHouse {
		if clickhouseDSN == "" {
			exit(errors.New("clickhouse DSN is required unless -skip-clickhouse is set"))
		}
		chDB = openAndPing(ctx, "clickhouse", clickhouseDSN, migrations.ClickHouse)
		defer chDB.Close()
	}
	if !skipPostgres || !skipClickHouse {
		logger.Info("applying migrations", "postgres", !skipPostgres, "clickhouse", !skipClickHouse, "advisory_lock", pgDB != nil)
		if err := migrations.ApplyAll(ctx, pgDB, !skipPostgres, chDB, !skipClickHouse); err != nil {
			exit(err)
		}
		logger.Info("migrations applied", "postgres", !skipPostgres, "clickhouse", !skipClickHouse)
	}
}

func openAndPing(ctx context.Context, driver string, dsn string, dialect migrations.Dialect) *sql.DB {
	db, err := sql.Open(driver, dsn)
	if err != nil {
		exit(fmt.Errorf("open %s: %w", dialect, err))
	}
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		exit(fmt.Errorf("ping %s: %w", dialect, err))
	}
	return db
}

func env(name string, fallback string) string {
	value := os.Getenv(name)
	if value == "" {
		return fallback
	}
	return value
}

func exit(err error) {
	_, _ = fmt.Fprintf(os.Stderr, "%v\n", err)
	os.Exit(1)
}
