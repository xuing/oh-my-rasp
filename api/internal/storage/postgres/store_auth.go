package postgres

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/storage/entitlements"
)

func (s *Store) WithPasswordCheck(check control.PasswordCheck) *Store {
	s.checkPassword = check
	return s
}

func (s *Store) Login(ctx context.Context, email string, password string) (control.Session, control.User, error) {
	verified, err := control.SignIn(email, password, s.checkPassword, func(key string) (control.User, bool, error) {
		user, err := s.userByAccountKey(ctx, key)
		if errors.Is(err, sql.ErrNoRows) {
			return control.User{}, false, nil
		}
		return user, err == nil, err
	})
	if err != nil {
		return control.Session{}, control.User{}, err
	}
	return s.issueSession(ctx, verified)
}

// issueSession mints a session for a user whose password was checked against
// verified.PasswordHash. The user's row is locked for writing first, with the
// hash and the disabled state re-checked under the lock (the statement waits
// for a writer that holds the row and then tests the new row), so a password
// change or disable that commits after the check wins; one that commits after
// the insert finds the session and revokes it. The lock is taken for writing
// at once: two sign-ins that held the row shared and then updated it would
// deadlock.
//
// The sign-in time is read only once the lock is held, and the stored time
// never moves backwards: a sign-in that was stalled before its transaction,
// or a replica whose clock runs behind, must not overwrite a later one. The
// session expires a TTL after the time the account ends up recording.
func (s *Store) issueSession(ctx context.Context, verified control.User) (control.Session, control.User, error) {
	token := "ses_" + control.NewSecret() + control.NewSecret()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return control.Session{}, control.User{}, err
	}
	defer rollback(tx)
	unchanged, err := rowExists(ctx, tx, `
		SELECT 1 FROM users WHERE id = $1 AND password_hash = $2 AND disabled_at IS NULL
		FOR NO KEY UPDATE
	`, verified.ID, verified.PasswordHash)
	if err != nil {
		return control.Session{}, control.User{}, err
	}
	if !unchanged {
		return control.Session{}, control.User{}, control.ErrInvalidCredentials
	}
	var signedInAt time.Time
	if err := tx.QueryRowContext(ctx, `
		UPDATE users SET last_login_at = GREATEST(COALESCE(last_login_at, '-infinity'), $2)
		WHERE id = $1
		RETURNING last_login_at
	`, verified.ID, s.now().UTC()).Scan(&signedInAt); err != nil {
		return control.Session{}, control.User{}, err
	}
	session := control.Session{
		Token:     token,
		UserID:    verified.ID,
		ExpiresAt: signedInAt.Add(s.sessionTTL).UTC(),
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
	if err := s.auditAs(ctx, tx, control.UserActor(user.ID, user.Email, user.Name), "auth.login", "session", map[string]any{"email": user.Email}); err != nil {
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
			actor, err := s.recordedActor(ctx, tx, userID)
			if err != nil {
				return err
			}
			if err := s.auditAs(ctx, tx, actor, "auth.logout", "session", nil); err != nil {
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

// userByAccountKey finds the enabled user whose email has account key key
// (control.AccountKey). The email column is CITEXT, which finds the row by
// its index; the key decides, so the identity is control's and not the
// database's case folding. Every stored email is its own key, except a
// bootstrap administrator's from before keys were stored, which only
// trimmed its email: the key of that email is still the one it signs in by.
func (s *Store) userByAccountKey(ctx context.Context, key string) (control.User, error) {
	user, err := entitlements.ScanUser(s.db.QueryRowContext(ctx, `
		SELECT `+entitlements.UserColumns+`
		FROM users u
		WHERE email = $1 AND disabled_at IS NULL
	`, key))
	if err != nil {
		return control.User{}, err
	}
	if stored, _ := control.AccountKey(user.Email); stored != key {
		return control.User{}, sql.ErrNoRows
	}
	return user, nil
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
