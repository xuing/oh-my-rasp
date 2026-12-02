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
	"golang.org/x/crypto/bcrypt"
)

func (s *Store) Login(ctx context.Context, email string, password string) (control.Session, control.User, error) {
	user, err := s.userByEmail(ctx, email)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return control.Session{}, control.User{}, control.ErrUnauthorized
		}
		return control.Session{}, control.User{}, err
	}
	if bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(password)) != nil {
		return control.Session{}, control.User{}, control.ErrUnauthorized
	}
	token := "ses_" + control.NewSecret() + control.NewSecret()
	session := control.Session{
		Token:     token,
		UserID:    user.ID,
		ExpiresAt: s.now().Add(s.sessionTTL).UTC(),
	}
	if _, err := s.db.ExecContext(ctx, `
		INSERT INTO sessions (token_hash, user_id, expires_at)
		VALUES ($1, $2, $3)
	`, hashSecret(token), session.UserID, session.ExpiresAt); err != nil {
		return control.Session{}, control.User{}, err
	}
	if err := s.audit(ctx, s.db, user.ID, "auth.login", "session", map[string]any{"email": strings.ToLower(email)}); err != nil {
		return control.Session{}, control.User{}, err
	}
	if s.sessionCache != nil {
		_ = s.sessionCache.SetSessionUser(ctx, hashSecret(token), publicUser(user), session.ExpiresAt.Sub(s.now()))
	}
	return session, user, nil
}

func (s *Store) Logout(ctx context.Context, token string) error {
	token = strings.TrimSpace(token)
	if token == "" {
		return control.ErrUnauthorized
	}
	tokenHash := hashSecret(token)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer rollback(tx)
	var userID string
	err = tx.QueryRowContext(ctx, `
		DELETE FROM sessions
		WHERE token_hash = $1
		RETURNING user_id
	`, tokenHash).Scan(&userID)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if userID != "" {
		if err := s.audit(ctx, tx, userID, "auth.logout", "session", nil); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if s.sessionCache != nil {
		_ = s.sessionCache.DeleteSession(ctx, tokenHash)
	}
	return nil
}

func (s *Store) UserForToken(ctx context.Context, token string) (control.User, error) {
	tokenHash := hashSecret(token)
	// PostgreSQL is strictly authoritative for session validity, revocation,
	// user disablement, and current roles so transient Valkey delete failures
	// or concurrent logout/role-downgrade races can never grant stale access.
	row := s.db.QueryRowContext(ctx, `
		SELECT u.id, u.email, u.name, u.password_hash, to_json(u.roles)::text, u.created_at, u.updated_at, u.disabled_at, s.expires_at
		FROM sessions s
		JOIN users u ON u.id = s.user_id
		WHERE s.token_hash = $1
			AND s.revoked_at IS NULL
			AND s.expires_at > $2
			AND u.disabled_at IS NULL
	`, tokenHash, s.now().UTC())
	user, _, err := scanSessionUser(row)
	if errors.Is(err, sql.ErrNoRows) {
		if s.sessionCache != nil {
			_ = s.sessionCache.DeleteSession(ctx, tokenHash)
		}
		return control.User{}, control.ErrUnauthorized
	}
	return user, err
}

func (s *Store) ListUsers(ctx context.Context, queries ...control.UserQuery) ([]control.User, error) {
	query := control.UserQuery{}
	if len(queries) > 0 {
		query = queries[0]
	}
	query, err := control.NormalizeUserQuery(query)
	if err != nil {
		return nil, err
	}
	sqlQuery := `
		SELECT id, email, name, password_hash, to_json(roles)::text, created_at, updated_at, disabled_at
		FROM users
	`
	args := []any{s.organizationID}
	where := []string{"organization_id = $1"}
	if query.Search != "" {
		args = append(args, "%"+query.Search+"%")
		where = append(where, fmt.Sprintf("(LOWER(id) LIKE $%d OR LOWER(email) LIKE $%d OR LOWER(name) LIKE $%d)", len(args), len(args), len(args)))
	}
	if query.Role != "" {
		args = append(args, query.Role)
		where = append(where, fmt.Sprintf("$%d::text = ANY(roles)", len(args)))
	}
	if query.Status == "active" {
		where = append(where, "disabled_at IS NULL")
	}
	if query.Status == "disabled" {
		where = append(where, "disabled_at IS NOT NULL")
	}
	sqlQuery += ` WHERE ` + strings.Join(where, " AND ") + ` ORDER BY email`
	rows, err := s.db.QueryContext(ctx, sqlQuery, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var users []control.User
	for rows.Next() {
		user, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		users = append(users, publicUser(user))
	}
	return users, rows.Err()
}

func (s *Store) CreateUser(ctx context.Context, actorID string, input control.User, password string) (control.User, error) {
	user, password, err := control.PrepareUser(input, password, s.now().UTC())
	if err != nil {
		return control.User{}, err
	}
	passwordHash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return control.User{}, err
	}
	user.ID = control.NewID("usr")
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return control.User{}, err
	}
	defer rollback(tx)
	row := tx.QueryRowContext(ctx, `
		INSERT INTO users (id, organization_id, email, name, password_hash, roles, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6::text[], $7, $8)
		ON CONFLICT (email) DO NOTHING
		RETURNING id, email, name, password_hash, to_json(roles)::text, created_at, updated_at, disabled_at
	`, user.ID, s.organizationID, user.Email, user.Name, string(passwordHash), rolesToPostgresArray(user.Roles), user.CreatedAt.UTC(), user.UpdatedAt.UTC())
	created, err := scanUser(row)
	if errors.Is(err, sql.ErrNoRows) {
		return control.User{}, fmt.Errorf("%w: user email already exists", control.ErrInvalid)
	}
	if err != nil {
		return control.User{}, err
	}
	if err := s.audit(ctx, tx, actorID, "user.create", created.ID, map[string]any{"email": created.Email, "roles": roleStrings(created.Roles)}); err != nil {
		return control.User{}, err
	}
	if err := tx.Commit(); err != nil {
		return control.User{}, err
	}
	return publicUser(created), nil
}

func (s *Store) UpdateUser(ctx context.Context, actorID string, userID string, input control.User) (control.User, error) {
	user, err := control.PrepareUserUpdate(input, s.now().UTC())
	if err != nil {
		return control.User{}, err
	}
	if actorID == userID {
		if user.DisabledAt != nil {
			return control.User{}, fmt.Errorf("%w: cannot disable your own user", control.ErrInvalid)
		}
		if !hasRole(user.Roles, control.RoleAdmin) {
			return control.User{}, fmt.Errorf("%w: cannot remove your own admin role", control.ErrInvalid)
		}
	}
	var disabledAt any
	if user.DisabledAt != nil {
		disabledAt = user.DisabledAt.UTC()
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return control.User{}, err
	}
	defer rollback(tx)
	var previousRolesJSON string
	if err := tx.QueryRowContext(ctx, `
		SELECT to_json(roles)::text
		FROM users
		WHERE id = $1 AND organization_id = $2
		FOR UPDATE
	`, userID, s.organizationID).Scan(&previousRolesJSON); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return control.User{}, control.ErrNotFound
		}
		return control.User{}, err
	}
	var previousRoles []control.Role
	if err := json.Unmarshal([]byte(previousRolesJSON), &previousRoles); err != nil {
		return control.User{}, err
	}
	row := tx.QueryRowContext(ctx, `
		UPDATE users
		SET name = $3, roles = $4::text[], disabled_at = $5, updated_at = $6
		WHERE id = $1 AND organization_id = $2
		RETURNING id, email, name, password_hash, to_json(roles)::text, created_at, updated_at, disabled_at
	`, userID, s.organizationID, user.Name, rolesToPostgresArray(user.Roles), disabledAt, user.UpdatedAt.UTC())
	updated, err := scanUser(row)
	if errors.Is(err, sql.ErrNoRows) {
		return control.User{}, control.ErrNotFound
	}
	if err != nil {
		return control.User{}, err
	}
	rolesChanged := !control.RolesEqual(previousRoles, updated.Roles)
	var revokedSessionHashes []string
	if updated.DisabledAt != nil || rolesChanged {
		rows, err := tx.QueryContext(ctx, `
			SELECT token_hash
			FROM sessions
			WHERE user_id = $1 AND revoked_at IS NULL
		`, userID)
		if err != nil {
			return control.User{}, err
		}
		for rows.Next() {
			var tokenHash string
			if err := rows.Scan(&tokenHash); err != nil {
				rows.Close()
				return control.User{}, err
			}
			revokedSessionHashes = append(revokedSessionHashes, tokenHash)
		}
		if err := rows.Close(); err != nil {
			return control.User{}, err
		}
		if err := rows.Err(); err != nil {
			return control.User{}, err
		}
		if _, err := tx.ExecContext(ctx, `
			UPDATE sessions
			SET revoked_at = $2
			WHERE user_id = $1 AND revoked_at IS NULL
		`, userID, s.now().UTC()); err != nil {
			return control.User{}, err
		}
	}
	if err := s.audit(ctx, tx, actorID, "user.update", updated.ID, map[string]any{"email": updated.Email, "roles": roleStrings(updated.Roles), "disabled": updated.DisabledAt != nil}); err != nil {
		return control.User{}, err
	}
	if err := tx.Commit(); err != nil {
		return control.User{}, err
	}
	if s.sessionCache != nil {
		for _, tokenHash := range revokedSessionHashes {
			_ = s.sessionCache.DeleteSession(ctx, tokenHash)
		}
	}
	return publicUser(updated), nil
}

func (s *Store) userByEmail(ctx context.Context, email string) (control.User, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, email, name, password_hash, to_json(roles)::text, created_at, updated_at, disabled_at
		FROM users
		WHERE email = $1 AND disabled_at IS NULL
	`, strings.TrimSpace(email))
	return scanUser(row)
}

func scanUser(row interface {
	Scan(...any) error
}) (control.User, error) {
	var user control.User
	var rolesJSON string
	var disabledAt sql.NullTime
	if err := row.Scan(&user.ID, &user.Email, &user.Name, &user.PasswordHash, &rolesJSON, &user.CreatedAt, &user.UpdatedAt, &disabledAt); err != nil {
		return control.User{}, err
	}
	if disabledAt.Valid {
		user.DisabledAt = &disabledAt.Time
	}
	var roles []string
	if err := json.Unmarshal([]byte(rolesJSON), &roles); err != nil {
		return control.User{}, err
	}
	for _, role := range roles {
		user.Roles = append(user.Roles, control.Role(role))
	}
	return user, nil
}

func scanSessionUser(row interface {
	Scan(...any) error
}) (control.User, time.Time, error) {
	var user control.User
	var rolesJSON string
	var expiresAt time.Time
	var disabledAt sql.NullTime
	if err := row.Scan(&user.ID, &user.Email, &user.Name, &user.PasswordHash, &rolesJSON, &user.CreatedAt, &user.UpdatedAt, &disabledAt, &expiresAt); err != nil {
		return control.User{}, time.Time{}, err
	}
	if disabledAt.Valid {
		user.DisabledAt = &disabledAt.Time
	}
	var roles []string
	if err := json.Unmarshal([]byte(rolesJSON), &roles); err != nil {
		return control.User{}, time.Time{}, err
	}
	for _, role := range roles {
		user.Roles = append(user.Roles, control.Role(role))
	}
	return user, expiresAt, nil
}

func publicUser(user control.User) control.User {
	user.PasswordHash = ""
	return user
}

func roleStrings(roles []control.Role) []string {
	out := make([]string, 0, len(roles))
	for _, role := range roles {
		out = append(out, string(role))
	}
	return out
}

func rolesToPostgresArray(roles []control.Role) string {
	values := roleStrings(roles)
	return "{" + strings.Join(values, ",") + "}"
}

func hasRole(roles []control.Role, role control.Role) bool {
	for _, candidate := range roles {
		if candidate == role {
			return true
		}
	}
	return false
}
