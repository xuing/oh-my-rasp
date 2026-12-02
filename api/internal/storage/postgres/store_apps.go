package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/ohmyrasp/control-plane/internal/control"
)

func (s *Store) ListApplications(ctx context.Context) ([]control.Application, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT a.id, a.name, a.description, a.created_at,
			COALESCE(a.policy_id, ''), COALESCE(a.policy_version, 0),
			COALESCE(json_agg(e.id ORDER BY e.name) FILTER (WHERE e.id IS NOT NULL), '[]')::text
		FROM applications a
		LEFT JOIN environments e ON e.application_id = a.id
		WHERE a.organization_id = $1 AND a.deleted_at IS NULL
		GROUP BY a.id
		ORDER BY a.name
	`, s.organizationID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var apps []control.Application
	for rows.Next() {
		var app control.Application
		var envIDs string
		if err := rows.Scan(&app.ID, &app.Name, &app.Description, &app.CreatedAt, &app.PolicyID, &app.PolicyVersion, &envIDs); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(envIDs), &app.EnvironmentIDs); err != nil {
			return nil, err
		}
		apps = append(apps, app)
	}
	return apps, rows.Err()
}

func (s *Store) CreateApplication(ctx context.Context, actorID string, input control.Application) (control.Application, error) {
	if strings.TrimSpace(input.Name) == "" {
		return control.Application{}, fmt.Errorf("%w: application name is required", control.ErrInvalid)
	}
	app := control.Application{
		ID:             control.NewID("app"),
		Name:           strings.TrimSpace(input.Name),
		Description:    input.Description,
		Secret:         control.NewSecret(),
		CreatedAt:      s.now().UTC(),
		EnvironmentIDs: []string{},
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return control.Application{}, err
	}
	defer rollback(tx)
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO applications (id, organization_id, name, description, secret_hash, secret_preview, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $7)
	`, app.ID, s.organizationID, app.Name, app.Description, hashSecret(app.Secret), secretPreview(app.Secret), app.CreatedAt); err != nil {
		return control.Application{}, mapConstraintError(err)
	}
	for _, setting := range control.DefaultApplicationSettings(app.ID, "", app.CreatedAt) {
		body, err := json.Marshal(setting.Value)
		if err != nil {
			return control.Application{}, err
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO application_settings (application_id, environment_id, key, value, updated_by, updated_at)
			VALUES ($1, NULLIF($2, ''), $3, $4::jsonb, $5, $6)
			ON CONFLICT (application_id, key) WHERE environment_id IS NULL DO NOTHING
		`, setting.ApplicationID, setting.EnvironmentID, setting.Key, string(body), actorID, setting.UpdatedAt.UTC()); err != nil {
			return control.Application{}, err
		}
	}
	if err := s.audit(ctx, tx, actorID, "application.create", app.ID, map[string]any{"name": app.Name}); err != nil {
		return control.Application{}, err
	}
	if err := tx.Commit(); err != nil {
		return control.Application{}, err
	}
	return app, nil
}

func (s *Store) RotateApplicationSecret(ctx context.Context, actorID string, appID string) (control.Application, error) {
	secret := control.NewSecret()
	now := s.now().UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return control.Application{}, err
	}
	defer rollback(tx)
	row := tx.QueryRowContext(ctx, `
		WITH updated AS (
			UPDATE applications
			SET secret_hash = $1, secret_preview = $2, updated_at = $3
			WHERE id = $4 AND organization_id = $5 AND deleted_at IS NULL
			RETURNING id, name, description, created_at,
				COALESCE(policy_id, '') AS policy_id,
				COALESCE(policy_version, 0) AS policy_version
		)
		SELECT u.id, u.name, u.description, u.created_at, u.policy_id, u.policy_version,
			COALESCE(json_agg(e.id ORDER BY e.name) FILTER (WHERE e.id IS NOT NULL), '[]')::text
		FROM updated u
		LEFT JOIN environments e ON e.application_id = u.id
		GROUP BY u.id, u.name, u.description, u.created_at, u.policy_id, u.policy_version
	`, hashSecret(secret), secretPreview(secret), now, appID, s.organizationID)
	var app control.Application
	var envIDs string
	if err := row.Scan(&app.ID, &app.Name, &app.Description, &app.CreatedAt, &app.PolicyID, &app.PolicyVersion, &envIDs); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return control.Application{}, control.ErrNotFound
		}
		return control.Application{}, err
	}
	if err := json.Unmarshal([]byte(envIDs), &app.EnvironmentIDs); err != nil {
		return control.Application{}, err
	}
	app.Secret = secret
	if err := s.audit(ctx, tx, actorID, "application.secret.rotate", app.ID, map[string]any{"name": app.Name}); err != nil {
		return control.Application{}, err
	}
	if err := tx.Commit(); err != nil {
		return control.Application{}, err
	}
	return app, nil
}

func (s *Store) DeleteApplication(ctx context.Context, actorID string, appID string) error {
	now := s.now().UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer rollback(tx)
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
		return err
	}
	if err := s.audit(ctx, tx, actorID, "application.delete", appID, map[string]any{"name": name}); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) CreateEnvironment(ctx context.Context, actorID string, appID string, input control.Environment) (control.Environment, error) {
	if strings.TrimSpace(input.Name) == "" {
		return control.Environment{}, fmt.Errorf("%w: environment name is required", control.ErrInvalid)
	}
	env := control.Environment{
		ID:            control.NewID("env"),
		ApplicationID: appID,
		Name:          strings.TrimSpace(input.Name),
		Kind:          input.Kind,
		CreatedAt:     s.now().UTC(),
	}
	if env.Kind == "" {
		env.Kind = "custom"
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return control.Environment{}, err
	}
	defer rollback(tx)
	exists, err := rowExists(ctx, tx, `SELECT 1 FROM applications WHERE id = $1 AND organization_id = $2 AND deleted_at IS NULL`, appID, s.organizationID)
	if err != nil {
		return control.Environment{}, err
	}
	if !exists {
		return control.Environment{}, control.ErrNotFound
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO environments (id, application_id, name, kind, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $5)
	`, env.ID, env.ApplicationID, env.Name, env.Kind, env.CreatedAt); err != nil {
		return control.Environment{}, mapConstraintError(err)
	}
	if err := s.audit(ctx, tx, actorID, "environment.create", env.ID, map[string]any{"application_id": appID, "name": env.Name}); err != nil {
		return control.Environment{}, err
	}
	if err := tx.Commit(); err != nil {
		return control.Environment{}, err
	}
	return env, nil
}
