package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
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
// verified.PasswordHash, before the lock where the slow hash holds nobody up.
// Under the lock the hash and the enabled state are read again, so a password
// change or a disable that committed after the check wins.
//
// The stored sign-in time never moves backwards: a sign-in that was stalled
// before its transaction, or a replica whose clock runs behind, must not
// overwrite a later one. The session expires a TTL after the time the account
// ends up recording.
func (s *Store) issueSession(ctx context.Context, verified control.User) (control.Session, control.User, error) {
	token := "ses_" + control.NewSecret() + control.NewSecret()
	var session control.Session
	user, err := within(ctx, s, signIn, func(ctx context.Context, tx *sql.Tx) (control.User, error) {
		unchanged, err := rowExists(ctx, tx, `
			SELECT 1 FROM users WHERE id = $1 AND password_hash = $2 AND disabled_at IS NULL
		`, verified.ID, verified.PasswordHash)
		if err != nil {
			return control.User{}, err
		}
		if !unchanged {
			return control.User{}, control.ErrInvalidCredentials
		}
		var signedInAt time.Time
		if err := tx.QueryRowContext(ctx, `
			UPDATE users SET last_login_at = GREATEST(COALESCE(last_login_at, '-infinity'), $2)
			WHERE id = $1
			RETURNING last_login_at
		`, verified.ID, s.now().UTC()).Scan(&signedInAt); err != nil {
			return control.User{}, err
		}
		session = control.Session{Token: token, UserID: verified.ID, ExpiresAt: signedInAt.Add(s.sessionTTL).UTC()}
		if _, err := tx.ExecContext(ctx, `INSERT INTO sessions (token_hash, user_id, expires_at) VALUES ($1, $2, $3)`, hashSecret(token), verified.ID, session.ExpiresAt); err != nil {
			return control.User{}, err
		}
		// The account as it is now, not as the password check read it: roles
		// changed since must not reach the session cache.
		user, err := entitlements.ScanUser(tx.QueryRowContext(ctx, `SELECT `+entitlements.UserColumns+` FROM users u WHERE u.id = $1`, verified.ID))
		if err != nil {
			return control.User{}, err
		}
		return user, s.auditAs(ctx, tx, control.UserActor(user.ID, user.Email, user.Name), "auth.login", "session", map[string]any{"email": user.Email})
	})
	if err != nil {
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
	err := s.transact(ctx, signIn, func(ctx context.Context, tx *sql.Tx) error {
		var actor control.RecordedActor
		err := tx.QueryRowContext(ctx, `
			DELETE FROM sessions s USING users u
			WHERE s.token_hash = $1 AND u.id = s.user_id
			RETURNING u.id, u.email::text, u.name
		`, tokenHash).Scan(&actor.ID, &actor.Email, &actor.Name)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		return s.auditAs(ctx, tx, control.UserActor(actor.ID, actor.Email, actor.Name), "auth.logout", "session", nil)
	})
	if err != nil {
		return err
	}
	if s.sessionCache != nil {
		_ = s.sessionCache.DeleteSession(ctx, tokenHash)
	}
	return nil
}

// UserForToken is the enabled user of a live session. PostgreSQL decides, not
// the session cache, so a cache that missed a logout or a role change never
// grants stale access.
func (s *Store) UserForToken(ctx context.Context, token string) (control.User, error) {
	tokenHash := hashSecret(token)
	user, err := entitlements.ScanUser(s.one().QueryRowContext(ctx, sessionUser, tokenHash, s.now().UTC()))
	if errors.Is(err, sql.ErrNoRows) {
		if s.sessionCache != nil {
			_ = s.sessionCache.DeleteSession(ctx, tokenHash)
		}
		return control.User{}, control.ErrUnauthorized
	}
	return user, err
}

// userByAccountKey finds the enabled user whose account key is key
// (control.AccountKey), by exact equality: the database's case folding has
// no say in which account an email names.
func (s *Store) userByAccountKey(ctx context.Context, key string) (control.User, error) {
	return entitlements.ScanUser(s.one().QueryRowContext(ctx, `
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
// key and cannot sign in. It runs in the seed job, which holds the
// installation lock exclusively, so the accounts it reads are every one
// that holds, or is about to hold, a key.
func keyAccounts(ctx context.Context, tx *sql.Tx) error {
	ids, keys, shared, err := misKeyedAccounts(ctx, tx)
	if err != nil || len(ids) == 0 {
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
func misKeyedAccounts(ctx context.Context, q reader) (ids []string, keys []string, shared []string, err error) {
	rows, err := q.QueryContext(ctx, `SELECT id, email, coalesce(account_key, '') FROM users ORDER BY id`)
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
	err := s.one().QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM users WHERE scope_restricted)`).Scan(&restricted)
	return restricted, err
}
