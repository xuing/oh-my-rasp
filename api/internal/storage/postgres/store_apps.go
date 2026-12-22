package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/tenancy"
)

// liveApplication confirms, with a plain read, that the application is live
// and in the caller's scope: the door admitted the request, but the
// application may have been deleted or the account's applications changed
// since the request named it.
func liveApplication(ctx context.Context, tx *sql.Tx, appID string) error {
	if !tenancy.FromContext(ctx).Allows(appID) {
		return control.ErrForbidden
	}
	live, err := rowExists(ctx, tx, `SELECT 1 FROM applications WHERE id = $1 AND deleted_at IS NULL`, appID)
	if err != nil {
		return err
	}
	if !live {
		return control.ErrNotFound
	}
	return nil
}

func (s *Store) ListApplications(ctx context.Context, scope tenancy.Scope) ([]control.Application, error) {
	return s.readApplicationsSnapshot(ctx, scope, "")
}

func (s *Store) GetApplication(ctx context.Context, appID string) (control.Application, error) {
	if appID == "" {
		return control.Application{}, control.ErrNotFound
	}
	apps, err := s.readApplicationsSnapshot(ctx, tenancy.All(), appID)
	if err != nil {
		return control.Application{}, err
	}
	if len(apps) == 0 {
		return control.Application{}, control.ErrNotFound
	}
	return apps[0], nil
}

// readApplicationsSnapshot reads applications, their fleet counts and their
// environments in one snapshot, so the answer is a state the database was in
// even while agents and environments change meanwhile.
func (s *Store) readApplicationsSnapshot(ctx context.Context, scope tenancy.Scope, appID string) ([]control.Application, error) {
	return within(ctx, s, read, func(ctx context.Context, tx *sql.Tx) ([]control.Application, error) {
		return s.readApplications(ctx, tx, scope, appID)
	})
}

// readApplication reads one application inside a writer's own transaction.
func (s *Store) readApplication(ctx context.Context, q reader, appID string) (control.Application, error) {
	apps, err := s.readApplications(ctx, q, tenancy.All(), appID)
	if err != nil {
		return control.Application{}, err
	}
	if len(apps) == 0 {
		return control.Application{}, control.ErrNotFound
	}
	return apps[0], nil
}

// readApplications reads the live applications in scope (one of them when
// appID is set) with their environments and fleet counts.
func (s *Store) readApplications(ctx context.Context, q reader, scope tenancy.Scope, appID string) ([]control.Application, error) {
	where, args := scope.PostgreSQL("a.id", []string{"a.deleted_at IS NULL"}, nil)
	if appID != "" {
		args = append(args, appID)
		where = append(where, fmt.Sprintf("a.id = $%d", len(args)))
	}
	args = append(args, s.now().UTC().Add(-s.offlineTTL()))
	online := connectivitySQL("g.status", "g.last_seen_at", fmt.Sprintf("$%d", len(args))) + " = 'online'"
	rows, err := q.QueryContext(ctx, `
		SELECT a.id, a.revision, a.name, a.description, a.secret_preview, a.secret_version, a.created_at, f.total, f.online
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
		if err := rows.Scan(&app.ID, &app.Revision, &app.Name, &app.Description, &app.SecretPreview, &app.SecretVersion, &app.CreatedAt, &app.Fleet.Total, &app.Fleet.Online); err != nil {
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
		SELECT `+environmentColumns+`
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
		env, err := scanEnvironment(envRows)
		if err != nil {
			return nil, err
		}
		byID[env.ApplicationID].Environments = append(byID[env.ApplicationID].Environments, env)
	}
	return apps, envRows.Err()
}

// CreateApplication stores the application with the environments in
// input.Environments in one transaction. The request's defaults and
// validation belong to the caller.
func (s *Store) CreateApplication(ctx context.Context, input control.Application) (control.Application, error) {
	now := s.now().UTC()
	secret := control.NewSecret()
	preview, _ := control.SecretPreview(secret)
	app := control.Application{
		Revision:      1,
		ID:            control.NewID("app"),
		Name:          input.Name,
		Description:   input.Description,
		SecretPreview: preview,
		SecretVersion: 1,
		CreatedAt:     now,
		Environments:  []control.Environment{},
	}
	err := s.transact(ctx, console, func(ctx context.Context, tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO applications (id, name, description, secret_hash, secret_preview, created_at, updated_at)
			VALUES ($1, $2, $3, $4, $5, $6, $6)
		`, app.ID, app.Name, app.Description, hashSecret(secret), app.SecretPreview, now); err != nil {
			return mapConstraintError(err)
		}
		for _, input := range input.Environments {
			env, err := s.insertEnvironment(ctx, tx, app.ID, input, now)
			if err != nil {
				return err
			}
			app.Environments = append(app.Environments, env)
		}
		return s.audit(ctx, tx, control.AuditApplicationCreate, app.ID, map[string]any{"name": app.Name})
	})
	if err != nil {
		return control.Application{}, err
	}
	control.SortEnvironments(app.Environments)
	app.Secret = secret
	return app, nil
}

func (s *Store) UpdateApplication(ctx context.Context, appID string, patch control.ApplicationPatch) (control.Application, error) {
	changed := map[string]any{}
	if patch.Name != nil {
		changed["name"] = *patch.Name
	}
	if patch.Description != nil {
		changed["description"] = *patch.Description
	}
	return within(ctx, s, console, func(ctx context.Context, tx *sql.Tx) (control.Application, error) {
		if err := liveApplication(ctx, tx, appID); err != nil {
			return control.Application{}, err
		}
		current, err := s.readApplication(ctx, tx, appID)
		if err != nil {
			return control.Application{}, err
		}
		if err := revise("application", current, current.Revision, patch.ExpectedRevision); err != nil {
			return control.Application{}, err
		}
		if _, err := tx.ExecContext(ctx, `
			UPDATE applications
			SET name = COALESCE($1, name), description = COALESCE($2, description), updated_at = $3, revision = revision + 1
			WHERE id = $4
		`, patch.Name, patch.Description, s.now().UTC(), appID); err != nil {
			return control.Application{}, mapConstraintError(err)
		}
		if err := s.audit(ctx, tx, control.AuditApplicationUpdate, appID, changed); err != nil {
			return control.Application{}, err
		}
		return s.readApplication(ctx, tx, appID)
	})
}

// RotateApplicationSecret replaces the secret and bumps its version, only
// from the version the caller read.
func (s *Store) RotateApplicationSecret(ctx context.Context, appID string, expectedVersion int64) (control.ApplicationSecret, error) {
	secret := control.NewSecret()
	preview, _ := control.SecretPreview(secret)
	return within(ctx, s, console, func(ctx context.Context, tx *sql.Tx) (control.ApplicationSecret, error) {
		if err := liveApplication(ctx, tx, appID); err != nil {
			return control.ApplicationSecret{}, err
		}
		var name string
		var version int64
		err := tx.QueryRowContext(ctx, `
			UPDATE applications
			SET secret_hash = $1, secret_preview = $2, secret_version = secret_version + 1, updated_at = $3
			WHERE id = $4 AND secret_version = $5
			RETURNING name, secret_version
		`, hashSecret(secret), preview, s.now().UTC(), appID, expectedVersion).Scan(&name, &version)
		if errors.Is(err, sql.ErrNoRows) {
			return control.ApplicationSecret{}, control.ErrSecretVersionStale
		}
		if err != nil {
			return control.ApplicationSecret{}, err
		}
		if err := s.audit(ctx, tx, control.AuditApplicationSecretRotate, appID, map[string]any{"name": name}); err != nil {
			return control.ApplicationSecret{}, err
		}
		return control.ApplicationSecret{Secret: secret, Preview: preview, Version: version}, nil
	})
}

// DeleteApplication marks the application deleted; its rows stay, and
// nothing serves them. The alerting it fed ends with it.
func (s *Store) DeleteApplication(ctx context.Context, appID string) error {
	return s.transact(ctx, console, func(ctx context.Context, tx *sql.Tx) error {
		if err := liveApplication(ctx, tx, appID); err != nil {
			return err
		}
		now := s.now().UTC()
		var name string
		if err := tx.QueryRowContext(ctx, `
			UPDATE applications SET deleted_at = $1, updated_at = $1 WHERE id = $2 RETURNING name
		`, now, appID).Scan(&name); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE policies SET deleted_at = $1 WHERE application_id = $2`, now, appID); err != nil {
			return err
		}
		if err := s.endApplicationAlerting(ctx, tx, appID); err != nil {
			return err
		}
		return s.audit(ctx, tx, control.AuditApplicationDelete, appID, map[string]any{"name": name})
	})
}

func (s *Store) insertEnvironment(ctx context.Context, tx *sql.Tx, appID string, input control.Environment, now time.Time) (control.Environment, error) {
	env := control.Environment{
		Revision:      1,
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

func (s *Store) CreateEnvironment(ctx context.Context, appID string, input control.Environment) (control.Environment, error) {
	return within(ctx, s, console, func(ctx context.Context, tx *sql.Tx) (control.Environment, error) {
		if err := liveApplication(ctx, tx, appID); err != nil {
			return control.Environment{}, err
		}
		env, err := s.insertEnvironment(ctx, tx, appID, input, s.now().UTC())
		if err != nil {
			return control.Environment{}, err
		}
		return env, s.audit(ctx, tx, control.AuditEnvironmentCreate, env.ID, map[string]any{"application_id": appID, "name": env.Name})
	})
}

func (s *Store) UpdateEnvironment(ctx context.Context, appID string, envID string, patch control.EnvironmentPatch) (control.Environment, error) {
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
	return within(ctx, s, console, func(ctx context.Context, tx *sql.Tx) (control.Environment, error) {
		if err := liveApplication(ctx, tx, appID); err != nil {
			return control.Environment{}, err
		}
		current, err := scanEnvironment(tx.QueryRowContext(ctx, `
			SELECT `+environmentColumns+` FROM environments WHERE id = $1 AND application_id = $2
		`, envID, appID))
		if errors.Is(err, sql.ErrNoRows) {
			return control.Environment{}, control.ErrNotFound
		}
		if err != nil {
			return control.Environment{}, err
		}
		if err := revise("environment", current, current.Revision, patch.ExpectedRevision); err != nil {
			return control.Environment{}, err
		}
		env, err := scanEnvironment(tx.QueryRowContext(ctx, `
			UPDATE environments
			SET name = COALESCE($1, name), kind = COALESCE($2, kind), updated_at = $3, revision = revision + 1
			WHERE id = $4
			RETURNING `+environmentColumns, patch.Name, kind, s.now().UTC(), envID))
		if err != nil {
			return control.Environment{}, mapConstraintError(err)
		}
		return env, s.audit(ctx, tx, control.AuditEnvironmentUpdate, envID, changed)
	})
}

const environmentColumns = `id, revision, application_id, name, kind, created_at`

func scanEnvironment(row interface{ Scan(...any) error }) (control.Environment, error) {
	var env control.Environment
	if err := row.Scan(&env.ID, &env.Revision, &env.ApplicationID, &env.Name, &env.Kind, &env.CreatedAt); err != nil {
		return control.Environment{}, err
	}
	env.Kind = control.NormalizeEnvironmentKind(env.Kind)
	return env, nil
}

// DeleteEnvironment refuses while agents are registered in the environment.
// Its settings go with it by cascade.
func (s *Store) DeleteEnvironment(ctx context.Context, appID string, envID string) error {
	return s.transact(ctx, console, func(ctx context.Context, tx *sql.Tx) error {
		if err := liveApplication(ctx, tx, appID); err != nil {
			return err
		}
		var name string
		err := tx.QueryRowContext(ctx, `SELECT name FROM environments WHERE id = $1 AND application_id = $2`, envID, appID).Scan(&name)
		if errors.Is(err, sql.ErrNoRows) {
			return control.ErrNotFound
		}
		if err != nil {
			return err
		}
		var agents int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM agents WHERE environment_id = $1`, envID).Scan(&agents); err != nil {
			return err
		}
		if agents > 0 {
			return control.ErrEnvironmentInUse(agents)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM environments WHERE id = $1`, envID); err != nil {
			return mapConstraintError(err)
		}
		return s.audit(ctx, tx, control.AuditEnvironmentDelete, envID, map[string]any{"application_id": appID, "name": name})
	})
}
