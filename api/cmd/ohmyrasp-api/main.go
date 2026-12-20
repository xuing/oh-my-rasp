package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	_ "github.com/ClickHouse/clickhouse-go/v2"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/ohmyrasp/control-plane/internal/alerting"
	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/httpapi"
	chstore "github.com/ohmyrasp/control-plane/internal/storage/clickhouse"
	"github.com/ohmyrasp/control-plane/internal/storage/migrations"
	pgstore "github.com/ohmyrasp/control-plane/internal/storage/postgres"
	vkstore "github.com/ohmyrasp/control-plane/internal/storage/valkey"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	startupCtx, cancelStartup := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancelStartup()
	store, limiter, cleanup, err := buildStore(startupCtx, logger)
	if err != nil {
		logger.Error("store initialization failed", "error", err)
		os.Exit(1)
	}
	defer cleanup()
	server := httpapi.NewServer(store, logger)
	server.WithMetricsCacheTTL(envDuration("OHMYRASP_METRICS_CACHE_TTL", 10*time.Second))
	if trustedRaw := env("OHMYRASP_TRUSTED_PROXIES", ""); trustedRaw != "" {
		trustedProxies, err := httpapi.ParseTrustedProxies(trustedRaw)
		if err != nil {
			logger.Error("invalid OHMYRASP_TRUSTED_PROXIES", "error", err)
			os.Exit(1)
		}
		server.WithTrustedProxies(trustedProxies)
		logger.Info("trusted proxies configured", "count", len(trustedProxies))
	}
	if metricsToken := env("OHMYRASP_METRICS_TOKEN", ""); metricsToken != "" {
		server.WithMetricsToken(metricsToken)
		logger.Info("metrics endpoint authentication enabled")
	} else {
		logger.Warn("OHMYRASP_METRICS_TOKEN is unset; anonymous metrics are enabled only while no operator is restricted")
	}
	if limiter != nil {
		server.WithRateLimiter(
			limiter,
			envInt64("OHMYRASP_RATE_LIMIT", 600),
			envDuration("OHMYRASP_RATE_LIMIT_WINDOW", time.Minute),
		)
		if throttleStore, ok := limiter.(httpapi.LoginThrottleStore); ok {
			server.WithLoginThrottleStore(throttleStore)
			logger.Info("valkey login throttle store enabled")
		}
	}
	workerCtx, stopWorkers := context.WithCancel(context.Background())
	alerts, err := alertDeliveryWorker(store, logger)
	if err != nil {
		logger.Error("invalid alert delivery settings", "error", err)
		os.Exit(1)
	}
	server.WithAlertWebhook(alerts.Webhook)
	if envBool("OHMYRASP_ALERT_DELIVERY_ENABLED", true) {
		go alerts.Run(workerCtx)
		logger.Info("alert delivery worker enabled")
	}
	if drainer, ok := store.(httpapi.EventOutboxDrainer); ok && envBool("OHMYRASP_EVENT_OUTBOX_DRAIN_ENABLED", true) {
		worker := httpapi.NewEventOutboxWorker(drainer, logger, httpapi.EventOutboxWorkerOptions{
			Interval:  envDuration("OHMYRASP_EVENT_OUTBOX_DRAIN_INTERVAL", 15*time.Second),
			BatchSize: envInt("OHMYRASP_EVENT_OUTBOX_DRAIN_BATCH_SIZE", 200),
			LeaseTTL:  envDuration("OHMYRASP_EVENT_OUTBOX_DRAIN_LEASE_TTL", 60*time.Second),
		})
		go worker.Run(workerCtx)
		logger.Info("event outbox drain worker enabled")
	}
	defer stopWorkers()

	addr := env("OHMYRASP_API_ADDR", ":8080")
	httpServer := &http.Server{
		Addr:              addr,
		Handler:           server.Routes(),
		ReadHeaderTimeout: 5 * time.Second,
	}

	errs := make(chan error, 1)
	go func() {
		logger.Info("ohmyrasp api listening", "addr", addr)
		errs <- httpServer.ListenAndServe()
	}()

	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGINT, syscall.SIGTERM)

	select {
	case sig := <-signals:
		logger.Info("shutdown signal received", "signal", sig.String())
	case err := <-errs:
		if !errors.Is(err, http.ErrServerClosed) {
			logger.Error("server failed", "error", err)
			os.Exit(1)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := httpServer.Shutdown(ctx); err != nil {
		logger.Error("server shutdown failed", "error", err)
		os.Exit(1)
	}
}

func env(name string, fallback string) string {
	value := os.Getenv(name)
	if value == "" {
		return fallback
	}
	return value
}

func buildStore(ctx context.Context, logger *slog.Logger) (control.Store, httpapi.RateLimiter, func(), error) {
	// Either store creates the first administrator with this email, held to
	// the invariant every account email holds.
	adminEmail, err := control.NormalizeAccountEmail(env("OHMYRASP_BOOTSTRAP_ADMIN_EMAIL", "admin@ohmyrasp.local"))
	if err != nil {
		return nil, nil, func() {}, fmt.Errorf("OHMYRASP_BOOTSTRAP_ADMIN_EMAIL must be an email address of at most %d characters without control characters or U+FFFD: %w", control.MaxAccountEmailLength, err)
	}
	mode := env("OHMYRASP_STORE", "")
	postgresDSN := env("OHMYRASP_POSTGRES_DSN", "")
	clickHouseDSN := env("OHMYRASP_CLICKHOUSE_DSN", "")
	valkeyAddr := env("OHMYRASP_VALKEY_ADDR", "")
	var limiter httpapi.RateLimiter
	cleanup := func() {}
	var valkeyCache *vkstore.Cache
	if valkeyAddr != "" {
		cache, err := vkstore.New(
			valkeyAddr,
			env("OHMYRASP_VALKEY_USERNAME", ""),
			env("OHMYRASP_VALKEY_PASSWORD", ""),
		)
		if err != nil {
			return nil, nil, func() {}, err
		}
		if err := cache.Ping(ctx); err != nil {
			cache.Close()
			return nil, nil, func() {}, err
		}
		valkeyCache = cache
		limiter = cache
		cleanup = func() { cache.Close() }
		logger.Info("valkey cache enabled", "addr", valkeyAddr)
	}
	if mode != "" && mode != "memory" && mode != "postgres" {
		cleanup()
		return nil, nil, func() {}, errors.New("OHMYRASP_STORE must be 'postgres' or 'memory'")
	}
	if mode == "memory" {
		bootstrapPassword := os.Getenv("OHMYRASP_BOOTSTRAP_ADMIN_PASSWORD")
		if bootstrapPassword == "" {
			cleanup()
			return nil, nil, func() {}, errors.New("OHMYRASP_BOOTSTRAP_ADMIN_PASSWORD is required for memory store bootstrap")
		}
		logger.Info("using in-memory store", "reason", memoryReason(mode, postgresDSN))
		store, err := control.NewMemoryStoreWithSeed(time.Now, control.MemorySeed{
			AdminEmail:        adminEmail,
			AdminPassword:     bootstrapPassword,
			AdminName:         env("OHMYRASP_BOOTSTRAP_ADMIN_NAME", "Default Admin"),
			ApplicationSecret: os.Getenv("OHMYRASP_BOOTSTRAP_APP_SECRET"),
			ApplicationName:   env("OHMYRASP_BOOTSTRAP_APP_NAME", "Local Java Service"),
			EnvironmentName:   env("OHMYRASP_BOOTSTRAP_ENVIRONMENT_NAME", "production"),
			EnvironmentKind:   env("OHMYRASP_BOOTSTRAP_ENVIRONMENT_KIND", "production"),
		})
		if err != nil {
			cleanup()
			return nil, nil, func() {}, err
		}
		return store.WithAgentOfflineTTL(envDuration("OHMYRASP_AGENT_OFFLINE_TTL", control.DefaultAgentOfflineTTL)), limiter, cleanup, nil
	}
	if postgresDSN == "" {
		cleanup()
		return nil, nil, func() {}, errors.New("OHMYRASP_POSTGRES_DSN is required unless OHMYRASP_STORE=memory")
	}

	db, err := sql.Open("pgx", postgresDSN)
	if err != nil {
		cleanup()
		return nil, nil, func() {}, err
	}
	db.SetMaxOpenConns(20)
	db.SetMaxIdleConns(5)
	db.SetConnMaxLifetime(30 * time.Minute)
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		cleanup()
		return nil, nil, func() {}, err
	}
	if envBool("OHMYRASP_AUTO_MIGRATE", false) {
		logger.Info("applying postgres migrations")
		if err := migrations.Apply(ctx, db, migrations.Postgres); err != nil {
			_ = db.Close()
			cleanup()
			return nil, nil, func() {}, err
		}
	}
	previousCleanup := cleanup
	cleanup = func() {
		_ = db.Close()
		previousCleanup()
	}
	// The password is needed only to initialize an empty database; the store
	// refuses to seed without it and starts an initialized one without.
	store, err := pgstore.NewStore(db, time.Now).WithBootstrapAdmin(
		adminEmail,
		os.Getenv("OHMYRASP_BOOTSTRAP_ADMIN_PASSWORD"),
		env("OHMYRASP_BOOTSTRAP_ADMIN_NAME", "Default Admin"),
	)
	if err != nil {
		cleanup()
		return nil, nil, func() {}, err
	}
	store.WithAgentOfflineTTL(envDuration("OHMYRASP_AGENT_OFFLINE_TTL", control.DefaultAgentOfflineTTL)).
		WithBootstrapApplicationSecret(os.Getenv("OHMYRASP_BOOTSTRAP_APP_SECRET"))
	if valkeyCache != nil {
		store.WithSessionCache(valkeyCache)
		logger.Info("postgres store valkey session cache enabled")
	}
	if clickHouseDSN != "" {
		chDB, err := sql.Open("clickhouse", clickHouseDSN)
		if err != nil {
			cleanup()
			return nil, nil, func() {}, err
		}
		chDB.SetMaxOpenConns(10)
		chDB.SetMaxIdleConns(5)
		chDB.SetConnMaxLifetime(30 * time.Minute)
		if err := chDB.PingContext(ctx); err != nil {
			_ = chDB.Close()
			cleanup()
			return nil, nil, func() {}, err
		}
		if envBool("OHMYRASP_AUTO_MIGRATE", false) {
			logger.Info("applying clickhouse migrations")
			if err := migrations.Apply(ctx, chDB, migrations.ClickHouse); err != nil {
				_ = chDB.Close()
				cleanup()
				return nil, nil, func() {}, err
			}
		}
		analytics := chstore.NewAnalytics(chDB, time.Now).
			WithAsyncInsert(envBool("OHMYRASP_CLICKHOUSE_ASYNC_INSERT", false))
		store.WithEventAnalytics(analytics)
		previousCleanup := cleanup
		cleanup = func() {
			_ = chDB.Close()
			previousCleanup()
		}
		logger.Info("clickhouse analytics enabled")
	}
	if err := store.EnsureSeedData(ctx); err != nil {
		if errors.Is(err, pgstore.ErrBootstrapPasswordRequired) {
			err = fmt.Errorf("set OHMYRASP_BOOTSTRAP_ADMIN_PASSWORD to initialize an empty database: %w", err)
		}
		cleanup()
		return nil, nil, func() {}, err
	}
	logger.Info("using postgres store")
	return store, limiter, cleanup, nil
}

func envBool(name string, fallback bool) bool {
	value := os.Getenv(name)
	if value == "" {
		return fallback
	}
	parsed, err := strconv.ParseBool(value)
	if err != nil {
		return fallback
	}
	return parsed
}

func envInt64(name string, fallback int64) int64 {
	value := os.Getenv(name)
	if value == "" {
		return fallback
	}
	parsed, err := strconv.ParseInt(value, 10, 64)
	if err != nil {
		return fallback
	}
	return parsed
}

func envInt(name string, fallback int) int {
	value := os.Getenv(name)
	if value == "" {
		return fallback
	}
	parsed, err := strconv.Atoi(value)
	if err != nil {
		return fallback
	}
	return parsed
}

// alertDeliveryWorker builds the alert delivery worker from its settings,
// which alert target tests share. A duration that is set must be a positive
// one; the worker then refuses settings it cannot run with, as it would use
// them.
func alertDeliveryWorker(store control.Store, logger *slog.Logger) (*alerting.Worker, error) {
	options := alerting.Options{BatchSize: envInt("OHMYRASP_ALERT_DELIVERY_BATCH_SIZE", 50)}
	for _, setting := range []struct {
		name string
		into *time.Duration
	}{
		{"OHMYRASP_ALERT_DELIVERY_INTERVAL", &options.Interval},
		{"OHMYRASP_ALERT_DELIVERY_TIMEOUT", &options.RequestTimeout},
		{"OHMYRASP_ALERT_DELIVERY_LEASE_TTL", &options.LeaseTTL},
	} {
		value := os.Getenv(setting.name)
		if value == "" {
			continue
		}
		parsed, err := time.ParseDuration(value)
		if err != nil || parsed <= 0 {
			return nil, fmt.Errorf("%s (%q) must be a positive duration such as 30s", setting.name, value)
		}
		*setting.into = parsed
	}
	worker, err := alerting.NewWorker(store, logger, options)
	if err != nil {
		return nil, fmt.Errorf("OHMYRASP_ALERT_DELIVERY_TIMEOUT and OHMYRASP_ALERT_DELIVERY_LEASE_TTL: %w", err)
	}
	return worker, nil
}

func envDuration(name string, fallback time.Duration) time.Duration {
	value := os.Getenv(name)
	if value == "" {
		return fallback
	}
	parsed, err := time.ParseDuration(value)
	if err != nil {
		return fallback
	}
	return parsed
}

func memoryReason(mode string, postgresDSN string) string {
	if mode == "memory" {
		return "explicit"
	}
	if postgresDSN == "" {
		return "missing_postgres_dsn"
	}
	return "fallback"
}
