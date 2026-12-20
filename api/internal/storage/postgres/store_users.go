package postgres

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
	"strings"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/storage/entitlements"
	"golang.org/x/crypto/bcrypt"
)

func (s *Store) ListUsers(ctx context.Context, query control.UserQuery) ([]control.User, error) {
	query, err := control.NormalizeUserQuery(query)
	if err != nil {
		return nil, err
	}
	var args []any
	var where []string
	if query.Search != "" {
		args = append(args, query.Search)
		term := strconv.Itoa(len(args))
		where = append(where, "(strpos(lower(u.email::text), $"+term+") > 0 OR strpos(lower(u.name), $"+term+") > 0)")
	}
	if query.Role != "" {
		args = append(args, query.Role)
		where = append(where, "$"+strconv.Itoa(len(args))+"::text = ANY(u.roles)")
	}
	if query.Status == "active" {
		where = append(where, "u.disabled_at IS NULL")
	}
	if query.Status == "disabled" {
		where = append(where, "u.disabled_at IS NOT NULL")
	}
	statement := `SELECT ` + entitlements.UserColumns + ` FROM users u`
	if len(where) > 0 {
		statement += ` WHERE ` + strings.Join(where, " AND ")
	}
	rows, err := s.one().QueryContext(ctx, statement+` ORDER BY u.email`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	users := []control.User{}
	for rows.Next() {
		user, err := entitlements.ScanUser(rows)
		if err != nil {
			return nil, err
		}
		users = append(users, publicUser(user))
	}
	return users, rows.Err()
}

// GetUser is the user as ListUsers lists them.
func (s *Store) GetUser(ctx context.Context, userID string) (control.User, error) {
	user, err := entitlements.ScanUser(s.one().QueryRowContext(ctx, `SELECT `+entitlements.UserColumns+` FROM users u WHERE u.id = $1`, userID))
	if errors.Is(err, sql.ErrNoRows) {
		return control.User{}, control.ErrNotFound
	}
	if err != nil {
		return control.User{}, err
	}
	return publicUser(user), nil
}

func (s *Store) CreateUser(ctx context.Context, input control.NewUser) (control.User, error) {
	input, err := input.Normalize()
	if err != nil {
		return control.User{}, err
	}
	passwordHash, err := bcrypt.GenerateFromPassword([]byte(input.Password), bcrypt.DefaultCost)
	if err != nil {
		return control.User{}, err
	}
	return within(ctx, s, console, func(ctx context.Context, tx *sql.Tx) (control.User, error) {
		if err := requireLiveApplications(ctx, tx, input.Access.ApplicationIDs); err != nil {
			return control.User{}, err
		}
		now := s.now().UTC()
		id := control.NewID("usr")
		// A new account's email is its key (control.NormalizeAccountEmail),
		// and the key's index refuses a second account with it.
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO users (id, email, account_key, name, password_hash, roles, created_at, updated_at)
			VALUES ($1, $2, $3, $4, $5, $6::text[], $7, $7)
		`, id, input.Email, input.Email, input.Name, string(passwordHash), rolesToPostgresArray(input.Roles), now); err != nil {
			return control.User{}, mapConstraintError(err)
		}
		if err := entitlements.Replace(ctx, tx, id, input.Access); err != nil {
			return control.User{}, err
		}
		if err := s.audit(ctx, tx, "user.create", id, map[string]any{"email": input.Email, "roles": control.RoleStrings(input.Roles)}); err != nil {
			return control.User{}, err
		}
		created, err := userByID(ctx, tx, id)
		return publicUser(created), err
	})
}

func (s *Store) UpdateUser(ctx context.Context, userID string, patch control.UserPatch) (control.User, error) {
	patch, err := patch.Normalize()
	if err != nil {
		return control.User{}, err
	}
	var revoked []string
	user, err := within(ctx, s, console, func(ctx context.Context, tx *sql.Tx) (control.User, error) {
		current, err := userByID(ctx, tx, userID)
		if errors.Is(err, sql.ErrNoRows) {
			return control.User{}, control.ErrNotFound
		}
		if err != nil {
			return control.User{}, err
		}
		if err := revise("user", publicUser(current), current.Revision, patch.ExpectedRevision); err != nil {
			return control.User{}, err
		}
		if patch.Access != nil {
			if err := requireLiveApplications(ctx, tx, patch.Access.ApplicationIDs); err != nil {
				return control.User{}, err
			}
		}
		updated, err := control.ApplyUserPatch(current, patch, control.Caller(ctx).ID, s.now().UTC())
		if err != nil {
			return control.User{}, err
		}
		if control.IsActiveAdmin(current) && !control.IsActiveAdmin(updated) {
			field := "/roles"
			if updated.DisabledAt != nil {
				field = "/disabled"
			}
			if err := requireAnotherAdministrator(ctx, tx, userID, field); err != nil {
				return control.User{}, err
			}
		}
		if _, err := tx.ExecContext(ctx, `
			UPDATE users SET name = $2, roles = $3::text[], disabled_at = $4, updated_at = $5, revision = revision + 1 WHERE id = $1
		`, userID, updated.Name, rolesToPostgresArray(updated.Roles), updated.DisabledAt, updated.UpdatedAt); err != nil {
			return control.User{}, err
		}
		// Access is rewritten when the patch names it, and for every
		// administrator, who always sees every application whatever was
		// stored before.
		if patch.Access != nil || updated.Applications.IsAll() && !current.Applications.IsAll() {
			access := control.UserAccess{Mode: control.AccessAll}
			if !updated.Applications.IsAll() {
				access = control.UserAccess{Mode: control.AccessSelected, ApplicationIDs: updated.Applications.IDs()}
			}
			if err := entitlements.Replace(ctx, tx, userID, access); err != nil {
				return control.User{}, err
			}
		}
		if updated.DisabledAt != nil && current.DisabledAt == nil || !control.RolesEqual(current.Roles, updated.Roles) {
			if revoked, err = s.revokeSessions(ctx, tx, userID, ""); err != nil {
				return control.User{}, err
			}
		}
		if err := s.audit(ctx, tx, "user.update", userID, map[string]any{"email": updated.Email, "roles": control.RoleStrings(updated.Roles), "disabled": updated.DisabledAt != nil}); err != nil {
			return control.User{}, err
		}
		return userByID(ctx, tx, userID)
	})
	if err != nil {
		return control.User{}, err
	}
	s.dropCachedSessions(ctx, revoked)
	return publicUser(user), nil
}

func (s *Store) DeleteUser(ctx context.Context, userID string) error {
	var revoked []string
	err := s.transact(ctx, console, func(ctx context.Context, tx *sql.Tx) error {
		if userID == control.Caller(ctx).ID {
			return control.ErrDeleteSelf
		}
		user, err := userByID(ctx, tx, userID)
		if errors.Is(err, sql.ErrNoRows) {
			return control.ErrNotFound
		}
		if err != nil {
			return err
		}
		if control.IsActiveAdmin(user) {
			if err := requireAnotherAdministrator(ctx, tx, userID, ""); err != nil {
				return err
			}
		}
		if revoked, err = s.revokeSessions(ctx, tx, userID, ""); err != nil {
			return err
		}
		// The audit row outlives the user, so it carries who they were.
		if err := s.audit(ctx, tx, "user.delete", userID, map[string]any{"email": user.Email, "name": user.Name, "roles": control.RoleStrings(user.Roles)}); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `DELETE FROM users WHERE id = $1`, userID)
		return err
	})
	if err != nil {
		return err
	}
	s.dropCachedSessions(ctx, revoked)
	return nil
}

// ResetUserPassword sets another user's password, prepared against the
// user's revision like any edit of them, and ends their sessions.
func (s *Store) ResetUserPassword(ctx context.Context, userID string, password string, expectedRevision int64) (control.User, error) {
	if fields := control.ValidatePassword("/password", password); len(fields) > 0 {
		return control.User{}, control.ValidationError{Fields: fields}
	}
	passwordHash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return control.User{}, err
	}
	var revoked []string
	user, err := within(ctx, s, console, func(ctx context.Context, tx *sql.Tx) (control.User, error) {
		if userID == control.Caller(ctx).ID {
			return control.User{}, control.ErrResetSelf
		}
		current, err := userByID(ctx, tx, userID)
		if errors.Is(err, sql.ErrNoRows) {
			return control.User{}, control.ErrNotFound
		}
		if err != nil {
			return control.User{}, err
		}
		if err := revise("user", publicUser(current), current.Revision, expectedRevision); err != nil {
			return control.User{}, err
		}
		if _, err := tx.ExecContext(ctx, `
			UPDATE users SET password_hash = $2, updated_at = $3, revision = revision + 1 WHERE id = $1
		`, userID, string(passwordHash), s.now().UTC()); err != nil {
			return control.User{}, err
		}
		if revoked, err = s.revokeSessions(ctx, tx, userID, ""); err != nil {
			return control.User{}, err
		}
		if err := s.audit(ctx, tx, "user.password_reset", userID, map[string]any{"email": current.Email}); err != nil {
			return control.User{}, err
		}
		return userByID(ctx, tx, userID)
	})
	if err != nil {
		return control.User{}, err
	}
	s.dropCachedSessions(ctx, revoked)
	return publicUser(user), nil
}

// ChangeOwnPassword compares the current password before the lock, where the
// slow hash holds nobody up, and confirms under it that the stored hash is
// still the one it compared. The caller's other sessions end; the one that
// made the change stays.
func (s *Store) ChangeOwnPassword(ctx context.Context, currentPassword string, newPassword string) error {
	if fields := control.ValidatePassword("/new_password", newPassword); len(fields) > 0 {
		return control.ValidationError{Fields: fields}
	}
	verified, err := s.signInHash(ctx, control.Caller(ctx).ID)
	if err != nil {
		return err
	}
	if !control.CurrentPasswordMatches(verified, currentPassword) {
		return control.WrongCurrentPassword()
	}
	passwordHash, err := bcrypt.GenerateFromPassword([]byte(newPassword), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	var revoked []string
	err = s.transact(ctx, console, func(ctx context.Context, tx *sql.Tx) error {
		caller := control.Caller(ctx)
		var email string
		err := tx.QueryRowContext(ctx, `
			UPDATE users SET password_hash = $3, updated_at = $4, revision = revision + 1 WHERE id = $1 AND password_hash = $2 RETURNING email
		`, caller.ID, verified, string(passwordHash), s.now().UTC()).Scan(&email)
		if errors.Is(err, sql.ErrNoRows) {
			return control.WrongCurrentPassword()
		}
		if err != nil {
			return err
		}
		authorization, _ := control.AuthorizationFrom(ctx)
		if revoked, err = s.revokeSessions(ctx, tx, caller.ID, hashSecret(authorization.SessionToken)); err != nil {
			return err
		}
		return s.audit(ctx, tx, "user.password_change", caller.ID, map[string]any{"email": email})
	})
	if err != nil {
		return err
	}
	s.dropCachedSessions(ctx, revoked)
	return nil
}

// signInHash is the password hash of the enabled account userID, the one a
// password change compares before it takes the lock.
func (s *Store) signInHash(ctx context.Context, userID string) (string, error) {
	var hash string
	err := s.one().QueryRowContext(ctx, `SELECT password_hash FROM users WHERE id = $1 AND disabled_at IS NULL`, userID).Scan(&hash)
	if errors.Is(err, sql.ErrNoRows) {
		return "", control.ErrUnauthorized
	}
	return hash, err
}

// requireLiveApplications refuses ids that do not all name a live
// application.
func requireLiveApplications(ctx context.Context, tx *sql.Tx, ids []string) error {
	live, err := entitlements.AllLive(ctx, tx, ids)
	if err != nil {
		return err
	}
	if !live {
		return control.UnknownApplications()
	}
	return nil
}

func userByID(ctx context.Context, q reader, userID string) (control.User, error) {
	return entitlements.ScanUser(q.QueryRowContext(ctx, `
		SELECT `+entitlements.UserColumns+` FROM users u WHERE u.id = $1
	`, userID))
}

// requireAnotherAdministrator refuses a change that would leave the
// installation without an active administrator other than userID; field
// names the member that causes it.
func requireAnotherAdministrator(ctx context.Context, tx *sql.Tx, userID string, field string) error {
	others, err := rowExists(ctx, tx, `
		SELECT 1 FROM users WHERE id <> $1 AND disabled_at IS NULL AND 'admin' = ANY(roles) LIMIT 1
	`, userID)
	if err != nil {
		return err
	}
	if !others {
		return control.LastAdminRefusal(field)
	}
	return nil
}

// revokeSessions ends the user's sessions except the one whose hash is keep
// (empty keeps none) and returns the hashes to drop from the session cache.
func (s *Store) revokeSessions(ctx context.Context, tx *sql.Tx, userID string, keep string) ([]string, error) {
	rows, err := tx.QueryContext(ctx, `
		UPDATE sessions SET revoked_at = $2
		WHERE user_id = $1 AND revoked_at IS NULL AND token_hash <> $3
		RETURNING token_hash
	`, userID, s.now().UTC(), keep)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var hashes []string
	for rows.Next() {
		var hash string
		if err := rows.Scan(&hash); err != nil {
			return nil, err
		}
		hashes = append(hashes, hash)
	}
	return hashes, rows.Err()
}

// dropCachedSessions removes revoked sessions from the cache after commit.
// PostgreSQL stays authoritative, so a failed delete cannot grant access.
func (s *Store) dropCachedSessions(ctx context.Context, hashes []string) {
	if s.sessionCache == nil {
		return
	}
	for _, hash := range hashes {
		_ = s.sessionCache.DeleteSession(ctx, hash)
	}
}
