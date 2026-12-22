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

	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/ohmyrasp/control-plane/internal/storage/migrations"
)

func main() {
	var postgresDSN string
	var timeout time.Duration
	var preflightOnly bool

	flag.StringVar(&postgresDSN, "postgres-dsn", env("OHMYRASP_POSTGRES_DSN", ""), "PostgreSQL DSN")
	flag.DurationVar(&timeout, "timeout", 30*time.Second, "how long to wait for the database to answer; the migrations themselves have no time limit")
	flag.BoolVar(&preflightOnly, "preflight", false, "print, as JSON, the migrations an upgrade would apply and what it would refuse, write nothing, and exit 1 when it would refuse")
	flag.Parse()

	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(logger)
	ctx := context.Background()

	if postgresDSN == "" {
		exit(errors.New("postgres DSN is required"))
	}
	db := openAndPing(ctx, timeout, postgresDSN)
	defer db.Close()

	if preflightOnly {
		report, err := migrations.Preflight(ctx, db)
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

	logger.Info("upgrading")
	if err := migrations.Upgrade(ctx, db); err != nil {
		exit(err)
	}
	logger.Info("upgraded")
}

func openAndPing(ctx context.Context, timeout time.Duration, dsn string) *sql.DB {
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		exit(fmt.Errorf("open postgres: %w", err))
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		exit(fmt.Errorf("ping postgres: %w", err))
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
