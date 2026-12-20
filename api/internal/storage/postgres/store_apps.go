package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/tenancy"
)

// liveApplicationOf restricts a query on a table that carries application_id
// to applications of the store's organization that are not deleted; the
// organization id is the query's parameter number organizationArg. A deleted
// application's rows stay in the tables, but nothing serves them, as in the
// memory store.
func liveApplicationOf(table string, organizationArg int) string {
	return fmt.Sprintf("EXISTS (SELECT 1 FROM applications live WHERE live.id = %s.application_id AND live.organization_id = $%d AND live.deleted_at IS NULL)", table, organizationArg)
}

// lockOrganization is the first lock of every writer that affects the scope
// of a policy assignment (organization, then application, then environment),
// so that two of them never wait on each other in opposite orders.
func (s *Store) lockOrganization(ctx context.Context, tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx, `SELECT 1 FROM organizations WHERE id = $1 FOR UPDATE`, s.organizationID)
	return err
}

func (s *Store) ListApplications(ctx context.Context, scope tenancy.Scope) ([]control.Application, error) {
	return s.readApplicationsSnapshot(ctx, scope, "")
}

func (s *Store) GetApplication(ctx context.Context, appID string) (control.Application, error) {
	if appID == "" {
		return control.Application{}, control.ErrNotFound
	}
	apps, err := s.readApplicationsSnapshot(ctx, nil, appID)
	if err != nil {
		return control.Application{}, err
	}
	if len(apps) == 0 {
		return control.Application{}, control.ErrNotFound
	}
	return apps[0], nil
}

// readApplicationsSnapshot reads applications, their fleet counts and their
// environments in one repeatable-read transaction, so the answer is a state
// the database was in even while agents and environments change meanwhile.
func (s *Store) readApplicationsSnapshot(ctx context.Context, scope tenancy.Scope, appID string) ([]control.Application, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer rollback(tx)
	return s.readApplications(ctx, tx, scope, appID)
}

// readApplication reads one application inside the writer's own transaction,
// which holds its row.
func (s *Store) readApplication(ctx context.Context, q queryer, appID string) (control.Application, error) {
	apps, err := s.readApplications(ctx, q, nil, appID)
	if err != nil {
		return control.Application{}, err
	}
	if len(apps) == 0 {
		return control.Application{}, control.ErrNotFound
	}
	return apps[0], nil
}

// readApplications reads the organization's live applications in scope (one
// of them when appID is set) with their environments and fleet counts.
func (s *Store) readApplications(ctx context.Context, q queryer, scope tenancy.Scope, appID string) ([]control.Application, error) {
	where, args := scope.PostgreSQL("a.id", []string{"a.organization_id = $1", "a.deleted_at IS NULL"}, []any{s.organizationID})
	if appID != "" {
		args = append(args, appID)
		where = append(where, fmt.Sprintf("a.id = $%d", len(args)))
	}
	args = append(args, s.now().UTC().Add(-s.offlineTTL()))
	online := connectivitySQL("g.status", "g.last_seen_at", fmt.Sprintf("$%d", len(args))) + " = 'online'"
	rows, err := q.QueryContext(ctx, `
		SELECT a.id, a.name, a.description, a.secret_preview, a.secret_version, a.created_at, f.total, f.online
		FROM applications a
		CROSS JOIN LATERAL (
			SELECT count(*) AS total, count(*) FILTER (WHERE `+online+`) AS online
			FROM agents g
			WHERE g.application_id = a.id AND g.ignored_at IS NULL
		) f
		WHERE `+strings.Join(where, " AND ")+`
		ORDER BY a.name, a.id`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	apps := []control.Application{}
	ids := []string{}
	for rows.Next() {
		var app control.Application
		if err := rows.Scan(&app.ID, &app.Name, &app.Description, &app.SecretPreview, &app.SecretVersion, &app.CreatedAt, &app.Fleet.Total, &app.Fleet.Online); err != nil {
			return nil, err
		}
		app.Environments = []control.Environment{}
		apps = append(apps, app)
		ids = append(ids, app.ID)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	if len(apps) == 0 {
		return apps, nil
	}
	envRows, err := q.QueryContext(ctx, `
		SELECT id, application_id, name, kind, created_at
		FROM environments
		WHERE application_id = ANY($1::text[])
		ORDER BY name COLLATE "C", id
	`, ids)
	if err != nil {
		return nil, err
	}
	defer envRows.Close()
	byID := make(map[string]*control.Application, len(apps))
	for i := range apps {
		byID[apps[i].ID] = &apps[i]
	}
	for envRows.Next() {
		var env control.Environment
		if err := envRows.Scan(&env.ID, &env.ApplicationID, &env.Name, &env.Kind, &env.CreatedAt); err != nil {
			return nil, err
		}
		env.Kind = control.NormalizeEnvironmentKind(env.Kind)
		byID[env.ApplicationID].Environments = append(byID[env.ApplicationID].Environments, env)
	}
	return apps, envRows.Err()
}

// CreateApplication stores the application with the environments in
// input.Environments in one transaction. The request's defaults and
// validation belong to the caller.
func (s *Store) CreateApplication(ctx context.Context, actorID string, input control.Application) (control.Application, error) {
	now := s.now().UTC()
	secret := control.NewSecret()
	preview, _ := control.SecretPreview(secret)
	app := control.Application{
		ID:            control.NewID("app"),
		Name:          input.Name,
		Description:   input.Description,
		SecretPreview: preview,
		SecretVersion: 1,
		CreatedAt:     now,
		Environments:  []control.Environment{},
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return control.Application{}, err
	}
	defer rollback(tx)
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO applications (id, organization_id, name, description, secret_hash, secret_preview, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $7)
	`, app.ID, s.organizationID, app.Name, app.Description, hashSecret(secret), app.SecretPreview, now); err != nil {
		return control.Application{}, mapConstraintError(err)
	}
	for _, setting := range control.DefaultApplicationSettings(app.ID, "", now) {
		body, err := json.Marshal(setting.Value)
		if err != nil {
			return control.Application{}, err
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO application_settings (application_id, environment_id, key, value, updated_by, updated_at)
			VALUES ($1, NULLIF($2, ''), $3, $4::jsonb, $5, $6)
			ON CONFLICT (application_id, key) WHERE environment_id IS NULL DO NOTHING
		`, setting.ApplicationID, setting.EnvironmentID, setting.Key, string(body), actorID, setting.UpdatedAt.UTC()); err != nil {
			return control.Application{}, mapConstraintError(err)
		}
	}
	for _, input := range input.Environments {
		env, err := s.insertEnvironment(ctx, tx, app.ID, input, now)
		if err != nil {
			return control.Application{}, err
		}
		app.Environments = append(app.Environments, env)
	}
	if err := s.audit(ctx, tx, actorID, "application.create", app.ID, map[string]any{"name": app.Name}); err != nil {
		return control.Application{}, mapConstraintError(err)
	}
	if err := tx.Commit(); err != nil {
		return control.Application{}, err
	}
	control.SortEnvironments(app.Environments)
	app.Secret = secret
	return app, nil
}

func (s *Store) UpdateApplication(ctx context.Context, actorID string, appID string, patch control.ApplicationPatch) (control.Application, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return control.Application{}, err
	}
	defer rollback(tx)
	changed := map[string]any{}
	if patch.Name != nil {
		changed["name"] = *patch.Name
	}
	if patch.Description != nil {
		changed["description"] = *patch.Description
	}
	result, err := tx.ExecContext(ctx, `
		UPDATE applications
		SET name = COALESCE($1, name), description = COALESCE($2, description), updated_at = $3
		WHERE id = $4 AND organization_id = $5 AND deleted_at IS NULL
	`, patch.Name, patch.Description, s.now().UTC(), appID, s.organizationID)
	if err != nil {
		return control.Application{}, mapConstraintError(err)
	}
	if n, err := result.RowsAffected(); err != nil {
		return control.Application{}, err
	} else if n == 0 {
		return control.Application{}, control.ErrNotFound
	}
	if err := s.audit(ctx, tx, actorID, "application.update", appID, changed); err != nil {
		return control.Application{}, mapConstraintError(err)
	}
	app, err := s.readApplication(ctx, tx, appID)
	if err != nil {
		return control.Application{}, err
	}
	if err := tx.Commit(); err != nil {
		return control.Application{}, err
	}
	return app, nil
}

// RotateApplicationSecret replaces the secret and bumps its version in one
// statement that applies only to the version the caller read.
func (s *Store) RotateApplicationSecret(ctx context.Context, actorID string, appID string, expectedVersion int64) (control.ApplicationSecret, error) {
	secret := control.NewSecret()
	preview, _ := control.SecretPreview(secret)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return control.ApplicationSecret{}, err
	}
	defer rollback(tx)
	var name string
	var version int64
	err = tx.QueryRowContext(ctx, `
		UPDATE applications
		SET secret_hash = $1, secret_preview = $2, secret_version = secret_version + 1, updated_at = $3
		WHERE id = $4 AND organization_id = $5 AND deleted_at IS NULL AND secret_version = $6
		RETURNING name, secret_version
	`, hashSecret(secret), preview, s.now().UTC(), appID, s.organizationID, expectedVersion).Scan(&name, &version)
	if errors.Is(err, sql.ErrNoRows) {
		// Not rotated: the application is gone, or its version moved on.
		exists, existsErr := rowExists(ctx, tx, `SELECT 1 FROM applications WHERE id = $1 AND organization_id = $2 AND deleted_at IS NULL`, appID, s.organizationID)
		if existsErr != nil {
			return control.ApplicationSecret{}, existsErr
		}
		if exists {
			return control.ApplicationSecret{}, control.ErrSecretVersionStale
		}
		return control.ApplicationSecret{}, control.ErrNotFound
	}
	if err != nil {
		return control.ApplicationSecret{}, mapConstraintError(err)
	}
	if err := s.audit(ctx, tx, actorID, "application.secret.rotate", appID, map[string]any{"name": name}); err != nil {
		return control.ApplicationSecret{}, mapConstraintError(err)
	}
	if err := tx.Commit(); err != nil {
		return control.ApplicationSecret{}, err
	}
	return control.ApplicationSecret{Secret: secret, Preview: preview, Version: version}, nil
}

// DeleteApplication locks the organization row, then the application row (the
// UPDATE), so it queues behind registrations and environment changes that
// hold the application row and runs before any that start later.
func (s *Store) DeleteApplication(ctx context.Context, actorID string, appID string) error {
	now := s.now().UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer rollback(tx)
	if err := s.lockOrganization(ctx, tx); err != nil {
		return err
	}
	var name string
	if err := tx.QueryRowContext(ctx, `
		UPDATE applications
		SET deleted_at = $1, updated_at = $1
		WHERE id = $2 AND organization_id = $3 AND deleted_at IS NULL
		RETURNING name
	`, now, appID, s.organizationID).Scan(&name); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return control.ErrNotFound
		}
		return mapConstraintError(err)
	}
	if err := s.endApplicationAlerting(ctx, tx, appID); err != nil {
		return err
	}
	if err := s.audit(ctx, tx, actorID, "application.delete", appID, map[string]any{"name": name}); err != nil {
		return mapConstraintError(err)
	}
	return tx.Commit()
}

// lockLiveApplication takes the application row, FOR SHARE for work that only
// needs the application to stay (creating an environment, registering an
// agent) or FOR UPDATE for work that must exclude those (deleting an
// environment). A deleted application is not found.
func (s *Store) lockLiveApplication(ctx context.Context, tx *sql.Tx, appID string, mode string) error {
	exists, err := rowExists(ctx, tx, `
		SELECT 1 FROM applications
		WHERE id = $1 AND organization_id = $2 AND deleted_at IS NULL
		FOR `+mode, appID, s.organizationID)
	if err != nil {
		return err
	}
	if !exists {
		return control.ErrNotFound
	}
	return nil
}

func (s *Store) insertEnvironment(ctx context.Context, tx *sql.Tx, appID string, input control.Environment, now time.Time) (control.Environment, error) {
	env := control.Environment{
		ID:            control.NewID("env"),
		ApplicationID: appID,
		Name:          input.Name,
		Kind:          control.NormalizeEnvironmentKind(input.Kind),
		CreatedAt:     now,
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO environments (id, application_id, name, kind, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $5)
	`, env.ID, env.ApplicationID, env.Name, env.Kind, env.CreatedAt); err != nil {
		return control.Environment{}, mapConstraintError(err)
	}
	return env, nil
}

func (s *Store) CreateEnvironment(ctx context.Context, actorID string, appID string, input control.Environment) (control.Environment, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return control.Environment{}, err
	}
	defer rollback(tx)
	if err := s.lockLiveApplication(ctx, tx, appID, "SHARE"); err != nil {
		return control.Environment{}, err
	}
	env, err := s.insertEnvironment(ctx, tx, appID, input, s.now().UTC())
	if err != nil {
		return control.Environment{}, err
	}
	if err := s.audit(ctx, tx, actorID, "environment.create", env.ID, map[string]any{"application_id": appID, "name": env.Name}); err != nil {
		return control.Environment{}, mapConstraintError(err)
	}
	if err := tx.Commit(); err != nil {
		return control.Environment{}, err
	}
	return env, nil
}

func (s *Store) UpdateEnvironment(ctx context.Context, actorID string, appID string, envID string, patch control.EnvironmentPatch) (control.Environment, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return control.Environment{}, err
	}
	defer rollback(tx)
	changed := map[string]any{"application_id": appID}
	if patch.Name != nil {
		changed["name"] = *patch.Name
	}
	var kind *string
	if patch.Kind != nil {
		normalized := control.NormalizeEnvironmentKind(*patch.Kind)
		kind = &normalized
		changed["kind"] = normalized
	}
	var env control.Environment
	err = tx.QueryRowContext(ctx, `
		UPDATE environments e
		SET name = COALESCE($1, e.name), kind = COALESCE($2, e.kind), updated_at = $3
		FROM applications a
		WHERE e.id = $4 AND e.application_id = $5 AND a.id = e.application_id
			AND a.organization_id = $6 AND a.deleted_at IS NULL
		RETURNING e.id, e.application_id, e.name, e.kind, e.created_at
	`, patch.Name, kind, s.now().UTC(), envID, appID, s.organizationID).Scan(&env.ID, &env.ApplicationID, &env.Name, &env.Kind, &env.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return control.Environment{}, control.ErrNotFound
	}
	if err != nil {
		return control.Environment{}, mapConstraintError(err)
	}
	env.Kind = control.NormalizeEnvironmentKind(env.Kind)
	if err := s.audit(ctx, tx, actorID, "environment.update", envID, changed); err != nil {
		return control.Environment{}, mapConstraintError(err)
	}
	if err := tx.Commit(); err != nil {
		return control.Environment{}, err
	}
	return env, nil
}

// DeleteEnvironment locks the organization, then the application row FOR
// UPDATE, which registrations (FOR SHARE) wait on, so the agent count it
// checks cannot grow before the environment is gone, and then the environment
// itself. What it validated stays true until it commits: an assignment holding
// the organization row has finished first. Settings of the environment go with
// it by cascade.
func (s *Store) DeleteEnvironment(ctx context.Context, actorID string, appID string, envID string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer rollback(tx)
	if err := s.lockOrganization(ctx, tx); err != nil {
		return err
	}
	if err := s.lockLiveApplication(ctx, tx, appID, "UPDATE"); err != nil {
		return err
	}
	var name string
	if err := tx.QueryRowContext(ctx, `SELECT name FROM environments WHERE id = $1 AND application_id = $2 FOR UPDATE`, envID, appID).Scan(&name); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return control.ErrNotFound
		}
		return err
	}
	var agents int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM agents WHERE environment_id = $1`, envID).Scan(&agents); err != nil {
		return err
	}
	if agents > 0 {
		return control.ErrEnvironmentInUse(agents)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM environments WHERE id = $1`, envID); err != nil {
		return mapConstraintError(err)
	}
	if err := s.audit(ctx, tx, actorID, "environment.delete", envID, map[string]any{"application_id": appID, "name": name}); err != nil {
		return mapConstraintError(err)
	}
	return tx.Commit()
}
