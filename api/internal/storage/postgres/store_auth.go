package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/storage/entitlements"
	"golang.org/x/crypto/bcrypt"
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
// verified.PasswordHash. The insert re-checks that hash and the disabled state
// under a share lock on the user row, so a password change or disable that
// commits after the check wins; one that commits after the insert finds the
// session and revokes it.
func (s *Store) issueSession(ctx context.Context, verified control.User) (control.Session, control.User, error) {
	token := "ses_" + control.NewSecret() + control.NewSecret()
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
		INSERT INTO sessions (token_hash, user_id, expires_at)
		SELECT $1, u.id, $3
		FROM users u
		WHERE u.id = $2 AND u.password_hash = $4 AND u.disabled_at IS NULL
		FOR SHARE
	`, hashSecret(token), verified.ID, session.ExpiresAt, verified.PasswordHash)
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
	// Read the user again under the share lock: roles changed since the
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
		SELECT ` + entitlements.UserColumns + `
		FROM users u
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
		user, err := entitlements.ScanUser(rows)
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
	// A new account's email is its key (control.NormalizeAccountEmail), and
	// the key's index refuses a second account with it.
	row := tx.QueryRowContext(ctx, `
		INSERT INTO users AS u (id, organization_id, email, account_key, name, password_hash, roles, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7::text[], $8, $9)
		RETURNING `+entitlements.UserColumns+`
	`, user.ID, s.organizationID, user.Email, user.Email, user.Name, string(passwordHash), rolesToPostgresArray(user.Roles), user.CreatedAt.UTC(), user.UpdatedAt.UTC())
	created, err := entitlements.ScanUser(row)
	if err != nil {
		return control.User{}, mapConstraintError(err)
	}
	if input.AllowedApplicationIDs != nil {
		if err := entitlements.Replace(ctx, tx, s.organizationID, &created, input.AllowedApplicationIDs); err != nil {
			return control.User{}, err
		}
	}
	if err := s.audit(ctx, tx, actorID, "user.create", created.ID, map[string]any{"email": created.Email, "roles": control.RoleStrings(created.Roles)}); err != nil {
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
		if !slices.Contains(user.Roles, control.RoleAdmin) {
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
		UPDATE users AS u
		SET name = $3, roles = $4::text[], disabled_at = $5, updated_at = $6
		WHERE id = $1 AND organization_id = $2
		RETURNING `+entitlements.UserColumns+`
	`, userID, s.organizationID, user.Name, rolesToPostgresArray(user.Roles), disabledAt, user.UpdatedAt.UTC())
	updated, err := entitlements.ScanUser(row)
	if errors.Is(err, sql.ErrNoRows) {
		return control.User{}, control.ErrNotFound
	}
	if err != nil {
		return control.User{}, err
	}
	if input.AllowedApplicationIDs != nil {
		if err := entitlements.Replace(ctx, tx, s.organizationID, &updated, input.AllowedApplicationIDs); err != nil {
			return control.User{}, err
		}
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
	if err := s.audit(ctx, tx, actorID, "user.update", updated.ID, map[string]any{"email": updated.Email, "roles": control.RoleStrings(updated.Roles), "disabled": updated.DisabledAt != nil}); err != nil {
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

// userByAccountKey finds the enabled user whose account key is key
// (control.AccountKey), by exact equality: the database's case folding has
// no say in which account an email names.
func (s *Store) userByAccountKey(ctx context.Context, key string) (control.User, error) {
	return entitlements.ScanUser(s.db.QueryRowContext(ctx, `
		SELECT `+entitlements.UserColumns+`
		FROM users u
		WHERE account_key = $1 AND disabled_at IS NULL
	`, key))
}

// keyAccounts gives every account the key its email names
// (control.AccountKey). The key is control's, which SQL does not compute, so
// the store keys accounts when it starts, not a migration. That reaches the
// accounts stored before keys were (migration store_account_keys), any a
// release from before then has inserted since, and any whose email an
// administrator has changed in the database, which is how accounts that
// share a key are told apart: the email is what is changed, and the key
// follows it here. Accounts whose emails name one key are refused, named,
// and the start fails with no key changed: which of them is the account is
// not the store's to guess. An account whose email names no account has no
// key and cannot sign in.
func keyAccounts(ctx context.Context, tx *sql.Tx) error {
	if ids, _, _, err := misKeyedAccounts(ctx, tx); err != nil || len(ids) == 0 {
		return err
	}
	// Writers of users wait from here until the keys commit, so the
	// accounts read below are every one that holds, or is about to hold, a
	// key.
	if _, err := tx.ExecContext(ctx, `LOCK TABLE users IN SHARE ROW EXCLUSIVE MODE`); err != nil {
		return err
	}
	ids, keys, shared, err := misKeyedAccounts(ctx, tx)
	if err != nil {
		return err
	}
	if len(shared) > 0 {
		return fmt.Errorf("accounts share an account key, so no account was keyed: %s; give all but one of each another email (UPDATE users SET email = ... WHERE id = ...), or delete them, and start again", strings.Join(shared, "; "))
	}
	// The keys are cleared before they are set: an account may take the
	// key another gives up.
	if _, err := tx.ExecContext(ctx, `UPDATE users SET account_key = NULL WHERE id = ANY($1::text[])`, ids); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `
		UPDATE users AS u SET account_key = k.key
		FROM unnest($1::text[], $2::text[]) AS k(id, key)
		WHERE u.id = k.id AND k.key <> ''
	`, ids, keys)
	return err
}

// misKeyedAccounts lists the accounts whose key is not the one their email
// names, each id with that key ("" when the email names no account), and,
// of those keys, each that the emails of more than one account name, with
// the accounts.
func misKeyedAccounts(ctx context.Context, tx *sql.Tx) (ids []string, keys []string, shared []string, err error) {
	rows, err := tx.QueryContext(ctx, `SELECT id, email, coalesce(account_key, '') FROM users ORDER BY id`)
	if err != nil {
		return nil, nil, nil, err
	}
	defer rows.Close()
	holders := map[string][]string{}
	for rows.Next() {
		var id, email, stored string
		if err := rows.Scan(&id, &email, &stored); err != nil {
			return nil, nil, nil, err
		}
		key, named := control.AccountKey(email)
		if named {
			holders[key] = append(holders[key], id+" <"+email+">")
		}
		if key != stored {
			ids, keys = append(ids, id), append(keys, key)
		}
	}
	for _, key := range keys {
		if len(holders[key]) > 1 {
			shared = append(shared, fmt.Sprintf("%q is the key of %s", key, strings.Join(holders[key], ", ")))
			delete(holders, key)
		}
	}
	return ids, keys, shared, rows.Err()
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
