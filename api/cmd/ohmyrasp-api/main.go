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
	"sync"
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

// connectTimeout is how long the API waits, when it starts, for each service
// it uses to answer.
const connectTimeout = 30 * time.Second

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(logger)
	store, limiter, cleanup, err := buildStore(context.Background(), connectTimeout, logger)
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
	if consoleDir := env("OHMYRASP_CONSOLE_DIR", ""); consoleDir != "" {
		if _, err := server.WithConsole(os.DirFS(consoleDir)); err != nil {
			logger.Error("invalid OHMYRASP_CONSOLE_DIR", "error", err)
			os.Exit(1)
		}
		logger.Info("web console enabled")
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
	defer stopWorkers()
	var workers sync.WaitGroup
	alerts, err := alertDeliveryWorker(store, logger)
	if err != nil {
		logger.Error("invalid alert delivery settings", "error", err)
		os.Exit(1)
	}
	server.WithAlertWebhook(alerts.Webhook)
	if envBool("OHMYRASP_ALERT_DELIVERY_ENABLED", true) {
		workers.Go(func() { alerts.Run(workerCtx) })
		logger.Info("alert delivery worker enabled")
	}
	if reconciler, ok := store.(httpapi.EventProjectionReconciler); ok && envBool("OHMYRASP_EVENT_PROJECTION_ENABLED", true) {
		worker := httpapi.NewEventProjectionWorker(reconciler, logger, envDuration("OHMYRASP_EVENT_PROJECTION_INTERVAL", 15*time.Second))
		workers.Go(func() { worker.Run(workerCtx) })
		logger.Info("event projection worker enabled")
	}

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

	stopWorkers()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	err = httpServer.Shutdown(ctx)
	// An alert being sent is recorded before the store closes, or the next
	// process would send it again.
	workers.Wait()
	if err != nil {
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

// buildStore connects to the services, waiting at most timeout for each to
// answer, and brings the installation to where the API can serve it. That
// work, an upgrade above all, grows with what the installation holds, so it
// has no time limit; its waits for a lock have their own.
func buildStore(ctx context.Context, timeout time.Duration, logger *slog.Logger) (control.Store, httpapi.RateLimiter, func(), error) {
	answers := func(ping func(context.Context) error) error {
		ctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		return ping(ctx)
	}
	// The store creates the first administrator with this email, held to the
	// invariant every account email holds.
	adminEmail, err := control.NormalizeAccountEmail(env("OHMYRASP_BOOTSTRAP_ADMIN_EMAIL", "admin@ohmyrasp.local"))
	if err != nil {
		return nil, nil, func() {}, fmt.Errorf("OHMYRASP_BOOTSTRAP_ADMIN_EMAIL must be an email address of at most %d characters without control characters or U+FFFD: %w", control.MaxAccountEmailLength, err)
	}
	postgresDSN := env("OHMYRASP_POSTGRES_DSN", "")
	clickHouseDSN := env("OHMYRASP_CLICKHOUSE_DSN", "")
	valkeyAddr := env("OHMYRASP_VALKEY_ADDR", "")
	var limiter httpapi.RateLimiter
	cleanup := func() {}
	if valkeyAddr != "" {
		cache, err := vkstore.New(
			valkeyAddr,
			env("OHMYRASP_VALKEY_USERNAME", ""),
			env("OHMYRASP_VALKEY_PASSWORD", ""),
		)
		if err != nil {
			return nil, nil, func() {}, err
		}
		if err := answers(cache.Ping); err != nil {
			cache.Close()
			return nil, nil, func() {}, err
		}
		limiter = cache
		cleanup = func() { cache.Close() }
		logger.Info("valkey enabled", "addr", valkeyAddr)
	}
	if postgresDSN == "" {
		cleanup()
		return nil, nil, func() {}, errors.New("OHMYRASP_POSTGRES_DSN is required")
	}

	db, err := sql.Open("pgx", postgresDSN)
	if err != nil {
		cleanup()
		return nil, nil, func() {}, err
	}
	db.SetMaxOpenConns(20)
	db.SetMaxIdleConns(5)
	db.SetConnMaxLifetime(30 * time.Minute)
	if err := answers(db.PingContext); err != nil {
		_ = db.Close()
		cleanup()
		return nil, nil, func() {}, err
	}
	previousCleanup := cleanup
	cleanup = func() {
		_ = db.Close()
		previousCleanup()
	}
	var chDB *sql.DB
	if clickHouseDSN != "" {
		chDB, err = sql.Open("clickhouse", clickHouseDSN)
		if err != nil {
			cleanup()
			return nil, nil, func() {}, err
		}
		chDB.SetMaxOpenConns(10)
		chDB.SetMaxIdleConns(5)
		chDB.SetConnMaxLifetime(30 * time.Minute)
		closePostgres := cleanup
		cleanup = func() {
			_ = chDB.Close()
			closePostgres()
		}
		if err := answers(chDB.PingContext); err != nil {
			cleanup()
			return nil, nil, func() {}, err
		}
	}
	// The API serves exactly the schema its migrations leave. It brings the
	// stores there itself when asked to, and otherwise refuses to start on
	// any other: one a migrator has yet to upgrade, or one this build cannot
	// stand on.
	stores := migrations.Stores{Postgres: db, ClickHouse: chDB}
	if envBool("OHMYRASP_AUTO_MIGRATE", false) {
		logger.Info("upgrading the stores")
		err = migrations.Upgrade(ctx, stores)
	} else {
		err = migrations.Verify(ctx, stores)
	}
	if err != nil {
		cleanup()
		return nil, nil, func() {}, err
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
	if chDB != nil {
		analytics := chstore.NewAnalytics(chDB, time.Now).
			WithAsyncInsert(envBool("OHMYRASP_CLICKHOUSE_ASYNC_INSERT", false))
		store.WithEventAnalytics(analytics)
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

// alertDeliveryWorker builds the alert delivery worker from its settings,
// which alert target tests share. A duration that is set must be a positive
// one; the worker then refuses settings it cannot run with, as it would use
// them. The batch size and lease settings of earlier versions are no longer
// read: the worker sends one delivery at a time, under a lease its request
// timeout sets.
func alertDeliveryWorker(store control.Store, logger *slog.Logger) (*alerting.Worker, error) {
	for _, retired := range []string{"OHMYRASP_ALERT_DELIVERY_BATCH_SIZE", "OHMYRASP_ALERT_DELIVERY_LEASE_TTL"} {
		if os.Getenv(retired) != "" {
			logger.Warn("this setting is no longer read: alert deliveries are sent one at a time, under a lease of the request timeout and two 5s margins", "setting", retired)
		}
	}
	var options alerting.Options
	for _, setting := range []struct {
		name string
		into *time.Duration
	}{
		{"OHMYRASP_ALERT_DELIVERY_INTERVAL", &options.Interval},
		{"OHMYRASP_ALERT_DELIVERY_TIMEOUT", &options.RequestTimeout},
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
		return nil, fmt.Errorf("OHMYRASP_ALERT_DELIVERY_TIMEOUT: %w", err)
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
