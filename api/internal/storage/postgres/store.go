package postgres

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/ohmyrasp/control-plane/internal/control"
	"golang.org/x/crypto/bcrypt"
)

// ErrBootstrapPasswordRequired is returned by EnsureSeedData when the database
// has not been initialized and no bootstrap admin password was configured.
var ErrBootstrapPasswordRequired = errors.New("bootstrap admin password is required to initialize the database")

const (
	defaultOrganizationID = "org_default"
	defaultAdminID        = "usr_admin"
	defaultAppID          = "app_default"
	defaultEnvironmentID  = "env_default"
)

type Store struct {
	db                  *sql.DB
	now                 func() time.Time
	organizationID      string
	bootstrapAdminEmail string
	bootstrapAdminPass  string
	bootstrapAdminName  string
	sessionTTL          time.Duration
	agentOfflineTTL     time.Duration
	analytics           EventAnalytics
	sessionCache        SessionCache
	agentPolicyCache    AgentPolicyCache
	checkPassword       control.PasswordCheck
}

type queryer interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

type EventAnalytics interface {
	// ProjectEvents writes events into analytics keyed by generation, so
	// writing one again leaves one copy.
	ProjectEvents(ctx context.Context, events []control.ProjectedEvent) error
	// RetractEvents withdraws generations of purged events from analytics,
	// returning once that is acknowledged; repeating it changes nothing. A
	// purge depends on it, so an analytics connection that cannot retract is
	// not one the store can use.
	RetractEvents(ctx context.Context, retractions []control.EventRetraction) error
	IngestDependency(ctx context.Context, dep control.Dependency, environmentID string) error
	EventOverview(ctx context.Context) (control.EventOverview, error)
	Observability(ctx context.Context, query control.ObservabilityQuery) (control.ObservabilityReport, error)
}

type RuleOverheadAnalytics interface {
	RecordRuleOverheads(ctx context.Context, samples []control.RuleOverheadSample) error
}

type MaintenanceAnalytics interface {
	CleanupOperationalData(ctx context.Context, request control.MaintenanceCleanupRequest) (control.MaintenanceCleanupReport, error)
}

type SessionCache interface {
	GetSessionUser(ctx context.Context, tokenHash string) (control.User, bool, error)
	SetSessionUser(ctx context.Context, tokenHash string, user control.User, ttl time.Duration) error
	DeleteSession(ctx context.Context, tokenHash string) error
}

type AgentPolicyCache interface {
	// GetAgentPolicy also returns the cache epoch it read; SetAgentPolicy must
	// be given that epoch so a load that races an invalidation is discarded.
	GetAgentPolicy(ctx context.Context, agentID string) (control.PolicyVersion, string, bool, error)
	SetAgentPolicy(ctx context.Context, agentID string, epoch string, policy control.PolicyVersion, ttl time.Duration) error
	InvalidateAgentPolicies(ctx context.Context) error
}

func NewStore(db *sql.DB, now func() time.Time) *Store {
	if now == nil {
		now = time.Now
	}
	return &Store{
		db:                  db,
		now:                 now,
		organizationID:      defaultOrganizationID,
		bootstrapAdminEmail: "admin@ohmyrasp.local",
		bootstrapAdminName:  "Default Admin",
		sessionTTL:          control.SessionTTL,
		agentOfflineTTL:     control.DefaultAgentOfflineTTL,
	}
}

func (s *Store) WithAgentOfflineTTL(ttl time.Duration) *Store {
	if ttl > 0 {
		s.agentOfflineTTL = ttl
	}
	return s
}

func (s *Store) offlineTTL() time.Duration {
	if s.agentOfflineTTL <= 0 {
		return control.DefaultAgentOfflineTTL
	}
	return s.agentOfflineTTL
}

func (s *Store) WithEventAnalytics(analytics EventAnalytics) *Store {
	s.analytics = analytics
	return s
}

func (s *Store) WithSessionCache(cache SessionCache) *Store {
	s.sessionCache = cache
	return s
}

func (s *Store) WithAgentPolicyCache(cache AgentPolicyCache) *Store {
	s.agentPolicyCache = cache
	return s
}

// WithBootstrapAdmin sets the administrator EnsureSeedData creates in an
// empty database. The email is held to the invariant of every account email
// (control.NormalizeAccountEmail); a blank one keeps the default.
func (s *Store) WithBootstrapAdmin(email string, password string, name string) (*Store, error) {
	if strings.TrimSpace(email) != "" {
		normalized, err := control.NormalizeAccountEmail(email)
		if err != nil {
			return nil, fmt.Errorf("bootstrap administrator email: %w", err)
		}
		s.bootstrapAdminEmail = normalized
	}
	if password != "" {
		s.bootstrapAdminPass = password
	}
	if strings.TrimSpace(name) != "" {
		s.bootstrapAdminName = strings.TrimSpace(name)
	}
	return s, nil
}

// EnsureSeedData creates the bootstrap organization, admin, default
// application and environment the first time the database is initialized, and
// adds default system settings missing from it on every start. Initialization
// is recorded in installation_state, so a bootstrap record deleted later is not
// created again.
func (s *Store) EnsureSeedData(ctx context.Context) error {
	if s.db == nil {
		return errors.New("database is required")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer rollback(tx)
	// Replicas starting together queue on this row; only the one whose insert
	// lands seeds, and the others see the bootstrap records once it commits.
	claim, err := tx.ExecContext(ctx, `INSERT INTO installation_state (id) VALUES (TRUE) ON CONFLICT (id) DO NOTHING`)
	if err != nil {
		return err
	}
	claimed, err := claim.RowsAffected()
	if err != nil {
		return err
	}
	if claimed == 1 {
		if err := s.seedInstallation(ctx, tx); err != nil {
			return err
		}
	}
	// Defaults have no author: a NULL updated_by keeps a later release's new
	// setting from depending on the bootstrap admin still existing.
	for _, setting := range control.DefaultSystemSettings(s.now().UTC()) {
		body, err := json.Marshal(setting.Value)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO system_settings (key, value, updated_by, updated_at)
			VALUES ($1, $2::jsonb, NULL, $3)
			ON CONFLICT (key) DO NOTHING
		`, setting.Key, string(body), setting.UpdatedAt.UTC()); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) seedInstallation(ctx context.Context, tx *sql.Tx) error {
	if s.bootstrapAdminPass == "" {
		return ErrBootstrapPasswordRequired
	}
	passwordHash, err := bcrypt.GenerateFromPassword([]byte(s.bootstrapAdminPass), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO organizations (id, name)
		VALUES ($1, $2)
		ON CONFLICT (id) DO NOTHING
	`, s.organizationID, "Default Organization"); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO users (id, organization_id, email, name, password_hash, roles)
		VALUES ($1, $2, $3, $4, $5, ARRAY['admin', 'security_engineer'])
		ON CONFLICT (email) DO NOTHING
	`, defaultAdminID, s.organizationID, s.bootstrapAdminEmail, s.bootstrapAdminName, string(passwordHash)); err != nil {
		return err
	}
	defaultAppSecret, err := generatedBootstrapSecret()
	if err != nil {
		return err
	}
	defaultAppPreview, _ := control.SecretPreview(defaultAppSecret)
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO applications (id, organization_id, name, description, secret_hash, secret_preview)
		VALUES ($1, $2, $3, $4, $5, $6)
		ON CONFLICT (id) DO NOTHING
	`, defaultAppID, s.organizationID, "Demo Java Service", "Seed application for local development", hashSecret(defaultAppSecret), defaultAppPreview); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO environments (id, application_id, name, kind)
		VALUES ($1, $2, $3, $4)
		ON CONFLICT (id) DO NOTHING
	`, defaultEnvironmentID, defaultAppID, "production", "production"); err != nil {
		return err
	}
	for _, setting := range control.DefaultApplicationSettings(defaultAppID, "", s.now().UTC()) {
		body, err := json.Marshal(setting.Value)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO application_settings (application_id, environment_id, key, value, updated_by, updated_at)
			VALUES ($1, NULLIF($2, ''), $3, $4::jsonb, $5, $6)
			ON CONFLICT (application_id, key) WHERE environment_id IS NULL DO NOTHING
		`, setting.ApplicationID, setting.EnvironmentID, setting.Key, string(body), defaultAdminID, setting.UpdatedAt.UTC()); err != nil {
			return err
		}
	}
	return nil
}

func generatedBootstrapSecret() (string, error) {
	var data [32]byte
	if _, err := rand.Read(data[:]); err != nil {
		return "", err
	}
	return "ohmyrasp_" + hex.EncodeToString(data[:]), nil
}

func first[T any](items []T) T {
	if len(items) == 0 {
		var zero T
		return zero
	}
	return items[0]
}

func scanCounts(ctx context.Context, q queryer, query string, target map[string]int, args ...any) error {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var key string
		var count int
		if err := rows.Scan(&key, &count); err != nil {
			return err
		}
		target[key] = count
	}
	return rows.Err()
}

type pinger interface {
	Ping(ctx context.Context) error
}

// CheckReadiness pings the required Postgres dependency (and any wired cache /
// analytics backends that expose a cheap Ping) so /readyz reflects real health.
func (s *Store) CheckReadiness(ctx context.Context) error {
	if s.db != nil {
		if err := s.db.PingContext(ctx); err != nil {
			return fmt.Errorf("postgres: %w", err)
		}
	}
	if p, ok := s.sessionCache.(pinger); ok {
		if err := p.Ping(ctx); err != nil {
			return fmt.Errorf("valkey: %w", err)
		}
	}
	if p, ok := s.analytics.(pinger); ok {
		if err := p.Ping(ctx); err != nil {
			return fmt.Errorf("clickhouse: %w", err)
		}
	}
	return nil
}

func (s *Store) audit(ctx context.Context, q queryer, actorID string, action string, resource string, details map[string]any) error {
	body, err := json.Marshal(emptyMap(details))
	if err != nil {
		return err
	}
	_, err = q.ExecContext(ctx, `
		INSERT INTO audit_logs (id, actor_id, action, resource, details, created_at)
		VALUES ($1, NULLIF($2, ''), $3, $4, $5::jsonb, $6)
	`, control.NewID("aud"), actorID, action, resource, string(body), s.now().UTC())
	return err
}

func auditActorForAgent(agentID string) string {
	if strings.TrimSpace(agentID) == "" {
		return "collector"
	}
	return agentID
}

func whereClauseWith(where string, clause string) string {
	if strings.TrimSpace(where) == "" {
		return " WHERE " + clause
	}
	return where + " AND " + clause
}

func rowExists(ctx context.Context, q queryer, query string, args ...any) (bool, error) {
	var value int
	err := q.QueryRowContext(ctx, query, args...).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

func hashSecret(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

func emptyMap(value map[string]any) map[string]any {
	if value == nil {
		return map[string]any{}
	}
	return value
}

func nullIfEmpty(value string) any {
	if value == "" {
		return nil
	}
	return value
}

const (
	uniqueViolation     = "23505"
	foreignKeyViolation = "23503"
	checkViolation      = "23514"
)

// uniqueConflicts names the conflict each unique constraint reports, matching
// what the memory store says for the same duplicate.
var uniqueConflicts = map[string]control.ConflictError{
	"idx_applications_organization_name_active": control.ErrApplicationNameTaken,
	"environments_application_id_name_key":      control.ErrEnvironmentNameTaken,
	"policies_organization_id_name_key":         control.ErrPolicyNameTaken,
	"users_email_key":                           control.ErrUserEmailTaken,
	"policy_versions_pkey":                      control.ErrPolicyVersionTaken,
}

// mapConstraintError turns an integrity violation into the domain error the
// API reports. Driver text never leaves this function; other errors pass
// through unchanged.
func mapConstraintError(err error) error {
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) {
		return err
	}
	switch pgErr.Code {
	case uniqueViolation:
		if conflict, ok := uniqueConflicts[pgErr.ConstraintName]; ok {
			return conflict
		}
		return control.ConflictError{Resource: pgErr.TableName, Message: "This record already exists."}
	case foreignKeyViolation:
		return fmt.Errorf("%w: the request refers to a record that does not exist", control.ErrInvalid)
	case checkViolation:
		return fmt.Errorf("%w: the request contains a value that is not allowed", control.ErrInvalid)
	}
	return err
}

func rollback(tx *sql.Tx) {
	_ = tx.Rollback()
}

// queryStrings returns the single text column of every row query selects.
func queryStrings(ctx context.Context, q queryer, query string, args ...any) ([]string, error) {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var values []string
	for rows.Next() {
		var value string
		if err := rows.Scan(&value); err != nil {
			return nil, err
		}
		values = append(values, value)
	}
	return values, rows.Err()
}
