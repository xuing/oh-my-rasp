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
)

func main() {
	var postgresDSN string
	var clickhouseDSN string
	var skipClickHouse bool
	var timeout time.Duration
	var preflightOnly bool

	flag.StringVar(&postgresDSN, "postgres-dsn", env("OHMYRASP_POSTGRES_DSN", ""), "PostgreSQL DSN")
	flag.StringVar(&clickhouseDSN, "clickhouse-dsn", env("OHMYRASP_CLICKHOUSE_DSN", ""), "ClickHouse DSN")
	flag.BoolVar(&skipClickHouse, "skip-clickhouse", false, "the installation has no ClickHouse")
	flag.DurationVar(&timeout, "timeout", 30*time.Second, "how long to wait for each database to answer; the migrations themselves have no time limit")
	flag.BoolVar(&preflightOnly, "preflight", false, "print, as JSON, the migrations an upgrade would apply and what it would refuse, write nothing, and exit 1 when it would refuse")
	flag.Parse()

	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(logger)
	ctx := context.Background()

	// PostgreSQL is always part of an upgrade: it holds the installation
	// lock, and ClickHouse is a projection of it.
	if postgresDSN == "" {
		exit(errors.New("postgres DSN is required"))
	}
	var stores migrations.Stores
	stores.Postgres = openAndPing(ctx, timeout, "pgx", postgresDSN, migrations.Postgres)
	defer stores.Postgres.Close()
	if !skipClickHouse {
		if clickhouseDSN == "" {
			exit(errors.New("clickhouse DSN is required unless -skip-clickhouse is set"))
		}
		stores.ClickHouse = openAndPing(ctx, timeout, "clickhouse", clickhouseDSN, migrations.ClickHouse)
		defer stores.ClickHouse.Close()
	}

	if preflightOnly {
		report, err := migrations.Preflight(ctx, stores)
		if err != nil {
			exit(err)
		}
		encoder := json.NewEncoder(os.Stdout)
		encoder.SetIndent("", "  ")
		if err := encoder.Encode(report); err != nil {
			exit(err)
		}
		if len(report.Refusals) > 0 {
			os.Exit(1)
		}
		return
	}

	logger.Info("upgrading", "clickhouse", stores.ClickHouse != nil)
	if err := migrations.Upgrade(ctx, stores); err != nil {
		exit(err)
	}
	logger.Info("upgraded", "clickhouse", stores.ClickHouse != nil)
}

func openAndPing(ctx context.Context, timeout time.Duration, driver string, dsn string, dialect migrations.Dialect) *sql.DB {
	db, err := sql.Open(driver, dsn)
	if err != nil {
		exit(fmt.Errorf("open %s: %w", dialect, err))
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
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
