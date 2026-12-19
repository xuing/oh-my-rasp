package postgres

import (
	"context"
	"database/sql"
	"errors"
	"strings"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/storage/entitlements"
	"golang.org/x/crypto/bcrypt"
)

func (s *Store) Login(ctx context.Context, email string, password string) (control.Session, control.User, error) {
	var verified control.User
	found := false
	if email, ok := control.LoginEmail(email); ok {
		user, err := s.userByEmail(ctx, email)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return control.Session{}, control.User{}, err
		}
		verified, found = user, err == nil
	}
	hash := control.DummyPasswordHash
	if found {
		hash = verified.PasswordHash
	}
	if bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) != nil || !found {
		return control.Session{}, control.User{}, control.ErrInvalidCredentials
	}
	return s.issueSession(ctx, verified)
}

// issueSession mints a session for a user whose password was checked against
// verified.PasswordHash. Recording the sign-in re-checks that hash and the
// disabled state under the user's row lock (the update waits for a writer
// that holds it and then tests the new row), so a password change or disable
// that commits after the check wins; one that commits after the insert finds
// the session and revokes it. The row is locked for writing at once: two
// sign-ins that held it shared and then updated it would deadlock.
func (s *Store) issueSession(ctx context.Context, verified control.User) (control.Session, control.User, error) {
	token := "ses_" + control.NewSecret() + control.NewSecret()
	signedInAt := s.now().UTC()
	session := control.Session{
		Token:     token,
		UserID:    verified.ID,
		ExpiresAt: s.now().Add(s.sessionTTL).UTC(),
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return control.Session{}, control.User{}, err
	}
	defer rollback(tx)
	result, err := tx.ExecContext(ctx, `
		UPDATE users SET last_login_at = $3
		WHERE id = $1 AND password_hash = $2 AND disabled_at IS NULL
	`, verified.ID, verified.PasswordHash, signedInAt)
	if err != nil {
		return control.Session{}, control.User{}, err
	}
	issued, err := result.RowsAffected()
	if err != nil {
		return control.Session{}, control.User{}, err
	}
	if issued == 0 {
		return control.Session{}, control.User{}, control.ErrInvalidCredentials
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO sessions (token_hash, user_id, expires_at) VALUES ($1, $2, $3)`, hashSecret(token), verified.ID, session.ExpiresAt); err != nil {
		return control.Session{}, control.User{}, err
	}
	// Read the user again under the row lock: roles changed since the
	// password check must not reach the session cache.
	user, err := entitlements.ScanUser(tx.QueryRowContext(ctx, `
		SELECT `+entitlements.UserColumns+`
		FROM users u
		WHERE u.id = $1
	`, verified.ID))
	if err != nil {
		return control.Session{}, control.User{}, err
	}
	if err := s.audit(ctx, tx, user.ID, "auth.login", "session", map[string]any{"email": user.Email}); err != nil {
		return control.Session{}, control.User{}, err
	}
	if err := tx.Commit(); err != nil {
		return control.Session{}, control.User{}, err
	}
	user = publicUser(user)
	if s.sessionCache != nil {
		_ = s.sessionCache.SetSessionUser(ctx, hashSecret(token), user, session.ExpiresAt.Sub(s.now()))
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
	// Like every other write to a user's sessions, the delete happens under
	// that user's row lock, so it cannot land between another request's
	// session check and its change. The row is found first without a lock; the
	// delete names both, so a session that moved on meanwhile deletes nothing.
	var userID string
	err = tx.QueryRowContext(ctx, `SELECT user_id FROM sessions WHERE token_hash = $1`, tokenHash).Scan(&userID)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if userID != "" {
		if _, err := tx.ExecContext(ctx, `SELECT 1 FROM users WHERE id = $1 FOR UPDATE`, userID); err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE token_hash = $1 AND user_id = $2`, tokenHash, userID)
		if err != nil {
			return err
		}
		deleted, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if deleted > 0 {
			if err := s.audit(ctx, tx, userID, "auth.logout", "session", nil); err != nil {
				return err
			}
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
		SELECT `+entitlements.UserColumns+`
		FROM sessions s
		JOIN users u ON u.id = s.user_id
		WHERE s.token_hash = $1
			AND s.revoked_at IS NULL
			AND s.expires_at > $2
			AND u.disabled_at IS NULL
	`, tokenHash, s.now().UTC())
	user, err := entitlements.ScanUser(row)
	if errors.Is(err, sql.ErrNoRows) {
		if s.sessionCache != nil {
			_ = s.sessionCache.DeleteSession(ctx, tokenHash)
		}
		return control.User{}, control.ErrUnauthorized
	}
	return user, err
}

func (s *Store) userByEmail(ctx context.Context, email string) (control.User, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT `+entitlements.UserColumns+`
		FROM users u
		WHERE email = $1 AND disabled_at IS NULL
	`, email)
	return entitlements.ScanUser(row)
}

func publicUser(user control.User) control.User {
	user.PasswordHash = ""
	return user
}

func rolesToPostgresArray(roles []control.Role) string {
	values := control.RoleStrings(roles)
	return "{" + strings.Join(values, ",") + "}"
}

func (s *Store) HasRestrictedOperators(ctx context.Context) (bool, error) {
	var restricted bool
	err := s.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM users WHERE organization_id=$1 AND scope_restricted)`, s.organizationID).Scan(&restricted)
	return restricted, err
}
