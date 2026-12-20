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

// Every change to who may administer the organization takes the locks in one
// order: the organization row, the applications it references (in id order),
// then user rows. Self-service credential changes, sign-in and logout take
// only one user row, so they queue behind a change that already holds it.

func (s *Store) ListUsers(ctx context.Context, query control.UserQuery) ([]control.User, error) {
	query, err := control.NormalizeUserQuery(query)
	if err != nil {
		return nil, err
	}
	args := []any{s.organizationID}
	where := []string{"u.organization_id = $1"}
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
	rows, err := s.db.QueryContext(ctx, `
		SELECT `+entitlements.UserColumns+`
		FROM users u
		WHERE `+strings.Join(where, " AND ")+`
		ORDER BY u.email
	`, args...)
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

func (s *Store) CreateUser(ctx context.Context, input control.NewUser) (control.User, error) {
	actor, _ := control.AuthorizationFrom(ctx)
	input, err := input.Normalize()
	if err != nil {
		return control.User{}, err
	}
	passwordHash, err := bcrypt.GenerateFromPassword([]byte(input.Password), bcrypt.DefaultCost)
	if err != nil {
		return control.User{}, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return control.User{}, err
	}
	defer rollback(tx)
	if err := s.lockAdminActor(ctx, tx, actor, "", input.Access.ApplicationIDs); err != nil {
		return control.User{}, err
	}
	now := s.now().UTC()
	id := control.NewID("usr")
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO users (id, organization_id, email, name, password_hash, roles, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6::text[], $7, $7)
	`, id, s.organizationID, input.Email, input.Name, string(passwordHash), rolesToPostgresArray(input.Roles), now); err != nil {
		return control.User{}, mapConstraintError(err)
	}
	if err := entitlements.Replace(ctx, tx, s.organizationID, id, input.Access); err != nil {
		return control.User{}, err
	}
	if err := s.audit(ctx, tx, "user.create", id, map[string]any{"email": input.Email, "roles": control.RoleStrings(input.Roles)}); err != nil {
		return control.User{}, err
	}
	created, err := s.userByID(ctx, tx, id)
	if err != nil {
		return control.User{}, err
	}
	if err := tx.Commit(); err != nil {
		return control.User{}, err
	}
	return publicUser(created), nil
}

func (s *Store) UpdateUser(ctx context.Context, userID string, patch control.UserPatch) (control.User, error) {
	actor, _ := control.AuthorizationFrom(ctx)
	patch, err := patch.Normalize()
	if err != nil {
		return control.User{}, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return control.User{}, err
	}
	defer rollback(tx)
	var referenced []string
	if patch.Access != nil {
		referenced = patch.Access.ApplicationIDs
	}
	if err := s.lockAdminActor(ctx, tx, actor, userID, referenced); err != nil {
		return control.User{}, err
	}
	current, err := s.lockUser(ctx, tx, userID)
	if err != nil {
		return control.User{}, err
	}
	updated, err := control.ApplyUserPatch(current, patch, actor.User.ID, s.now().UTC())
	if err != nil {
		return control.User{}, err
	}
	if control.IsActiveAdmin(current) && !control.IsActiveAdmin(updated) {
		others, err := s.hasOtherActiveAdmin(ctx, tx, userID)
		if err != nil {
			return control.User{}, err
		}
		if !others {
			field := "/roles"
			if updated.DisabledAt != nil {
				field = "/disabled"
			}
			return control.User{}, control.LastAdminRefusal(field)
		}
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE users SET name = $2, roles = $3::text[], disabled_at = $4, updated_at = $5 WHERE id = $1
	`, userID, updated.Name, rolesToPostgresArray(updated.Roles), updated.DisabledAt, updated.UpdatedAt); err != nil {
		return control.User{}, err
	}
	// Access is rewritten when the patch names it, and for every administrator,
	// who always sees every application whatever was stored before.
	if patch.Access != nil || updated.Applications.IsAll() && !current.Applications.IsAll() {
		access := control.UserAccess{Mode: control.AccessAll}
		if !updated.Applications.IsAll() {
			access = control.UserAccess{Mode: control.AccessSelected, ApplicationIDs: updated.Applications.IDs()}
		}
		if err := entitlements.Replace(ctx, tx, s.organizationID, userID, access); err != nil {
			return control.User{}, err
		}
	}
	var revoked []string
	if updated.DisabledAt != nil && current.DisabledAt == nil || !control.RolesEqual(current.Roles, updated.Roles) {
		if revoked, err = s.revokeSessions(ctx, tx, userID, ""); err != nil {
			return control.User{}, err
		}
	}
	if err := s.audit(ctx, tx, "user.update", userID, map[string]any{"email": updated.Email, "roles": control.RoleStrings(updated.Roles), "disabled": updated.DisabledAt != nil}); err != nil {
		return control.User{}, err
	}
	result, err := s.userByID(ctx, tx, userID)
	if err != nil {
		return control.User{}, err
	}
	if err := tx.Commit(); err != nil {
		return control.User{}, err
	}
	s.dropCachedSessions(ctx, revoked)
	return publicUser(result), nil
}

func (s *Store) DeleteUser(ctx context.Context, userID string) error {
	actor, _ := control.AuthorizationFrom(ctx)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer rollback(tx)
	if err := s.lockAdminActor(ctx, tx, actor, userID, nil); err != nil {
		return err
	}
	if userID == actor.User.ID {
		return control.ErrDeleteSelf
	}
	user, err := s.lockUser(ctx, tx, userID)
	if err != nil {
		return err
	}
	if control.IsActiveAdmin(user) {
		others, err := s.hasOtherActiveAdmin(ctx, tx, userID)
		if err != nil {
			return err
		}
		if !others {
			return control.LastAdminRefusal("")
		}
	}
	revoked, err := s.revokeSessions(ctx, tx, userID, "")
	if err != nil {
		return err
	}
	// The audit row outlives the user, so it carries who they were.
	if err := s.audit(ctx, tx, "user.delete", userID, map[string]any{"email": user.Email, "name": user.Name, "roles": control.RoleStrings(user.Roles)}); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM users WHERE id = $1`, userID); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.dropCachedSessions(ctx, revoked)
	return nil
}

func (s *Store) ResetUserPassword(ctx context.Context, userID string, password string) error {
	actor, _ := control.AuthorizationFrom(ctx)
	if fields := control.ValidatePassword("/password", password); len(fields) > 0 {
		return control.ValidationError{Fields: fields}
	}
	passwordHash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer rollback(tx)
	if err := s.lockAdminActor(ctx, tx, actor, userID, nil); err != nil {
		return err
	}
	if userID == actor.User.ID {
		return control.ErrResetSelf
	}
	user, err := s.lockUser(ctx, tx, userID)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE users SET password_hash = $2, updated_at = $3 WHERE id = $1`, userID, string(passwordHash), s.now().UTC()); err != nil {
		return err
	}
	revoked, err := s.revokeSessions(ctx, tx, userID, "")
	if err != nil {
		return err
	}
	if err := s.audit(ctx, tx, "user.password_reset", userID, map[string]any{"email": user.Email}); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.dropCachedSessions(ctx, revoked)
	return nil
}

func (s *Store) ChangeOwnPassword(ctx context.Context, currentPassword string, newPassword string) error {
	actor, _ := control.AuthorizationFrom(ctx)
	if fields := control.ValidatePassword("/new_password", newPassword); len(fields) > 0 {
		return control.ValidationError{Fields: fields}
	}
	// Check the session and the current password first, outside any lock: the
	// hash comparison is slow. The transaction confirms both still hold.
	var verified string
	err := s.db.QueryRowContext(ctx, `
		SELECT u.password_hash
		FROM sessions s JOIN users u ON u.id = s.user_id
		WHERE s.token_hash = $1 AND s.user_id = $2 AND s.revoked_at IS NULL AND s.expires_at > $3
			AND u.disabled_at IS NULL AND u.organization_id = $4
	`, hashSecret(actor.SessionToken), actor.User.ID, s.now().UTC(), s.organizationID).Scan(&verified)
	if errors.Is(err, sql.ErrNoRows) {
		return control.ErrUnauthorized
	}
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
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer rollback(tx)
	var email, hash string
	err = tx.QueryRowContext(ctx, `
		SELECT email, password_hash FROM users
		WHERE id = $1 AND organization_id = $2 AND disabled_at IS NULL
		FOR UPDATE
	`, actor.User.ID, s.organizationID).Scan(&email, &hash)
	if errors.Is(err, sql.ErrNoRows) {
		return control.ErrUnauthorized
	}
	if err != nil {
		return err
	}
	live, err := rowExists(ctx, tx, `
		SELECT 1 FROM sessions WHERE token_hash = $1 AND user_id = $2 AND revoked_at IS NULL AND expires_at > $3
	`, hashSecret(actor.SessionToken), actor.User.ID, s.now().UTC())
	if err != nil {
		return err
	}
	if !live {
		return control.ErrUnauthorized
	}
	if hash != verified {
		return control.WrongCurrentPassword()
	}
	if _, err := tx.ExecContext(ctx, `UPDATE users SET password_hash = $2, updated_at = $3 WHERE id = $1`, actor.User.ID, string(passwordHash), s.now().UTC()); err != nil {
		return err
	}
	revoked, err := s.revokeSessions(ctx, tx, actor.User.ID, hashSecret(actor.SessionToken))
	if err != nil {
		return err
	}
	if err := s.audit(ctx, tx, "user.password_change", actor.User.ID, map[string]any{"email": email}); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.dropCachedSessions(ctx, revoked)
	return nil
}

// lockAdminActor takes the organization lock, the locks on the applications
// the change references, then the actor's user row, and under them
// re-validates the request's origin: the presented session is live and its
// user, as they are now, is an enabled administrator. The session is read in a
// statement of its own after the row is locked, so it sees what the
// transaction that held the row committed (a snapshot taken before the wait
// would not). Every writer revokes sessions under the user's row lock, so the
// session cannot be revoked before commit. Every change that removes an
// administrator holds the organization lock, so the role check cannot go stale
// either. target is the user the change is about, "" when it is about none.
func (s *Store) lockAdminActor(ctx context.Context, tx *sql.Tx, actor control.Authorization, target string, applicationIDs []string) error {
	if _, err := tx.ExecContext(ctx, `SELECT 1 FROM organizations WHERE id = $1 FOR UPDATE`, s.organizationID); err != nil {
		return err
	}
	live, err := entitlements.LockApplications(ctx, tx, s.organizationID, applicationIDs)
	if err != nil {
		return err
	}
	// Taking the row exclusively for a change to the actor's own record is a
	// simplification: the organization lock already keeps two administrator
	// changes apart, and PostgreSQL upgrades a lone holder's share lock itself.
	mode := "SHARE"
	if target == actor.User.ID {
		mode = "UPDATE"
	}
	var administrator bool
	err = tx.QueryRowContext(ctx, `
		SELECT 'admin' = ANY(roles) FROM users
		WHERE id = $1 AND organization_id = $2 AND disabled_at IS NULL
		FOR `+mode, actor.User.ID, s.organizationID).Scan(&administrator)
	if errors.Is(err, sql.ErrNoRows) {
		return control.ErrUnauthorized
	}
	if err != nil {
		return err
	}
	hasSession, err := rowExists(ctx, tx, `
		SELECT 1 FROM sessions WHERE token_hash = $1 AND user_id = $2 AND revoked_at IS NULL AND expires_at > $3
	`, hashSecret(actor.SessionToken), actor.User.ID, s.now().UTC())
	if err != nil {
		return err
	}
	switch {
	case !hasSession:
		return control.ErrUnauthorized
	case !administrator:
		return control.ErrForbidden
	case !live:
		return control.UnknownApplications()
	}
	return nil
}

func (s *Store) lockUser(ctx context.Context, tx *sql.Tx, userID string) (control.User, error) {
	user, err := entitlements.ScanUser(tx.QueryRowContext(ctx, `
		SELECT `+entitlements.UserColumns+`
		FROM users u
		WHERE u.id = $1 AND u.organization_id = $2
		FOR UPDATE OF u
	`, userID, s.organizationID))
	if errors.Is(err, sql.ErrNoRows) {
		return control.User{}, control.ErrNotFound
	}
	return user, err
}

func (s *Store) userByID(ctx context.Context, q queryer, userID string) (control.User, error) {
	return entitlements.ScanUser(q.QueryRowContext(ctx, `
		SELECT `+entitlements.UserColumns+` FROM users u WHERE u.id = $1
	`, userID))
}

func (s *Store) hasOtherActiveAdmin(ctx context.Context, tx *sql.Tx, userID string) (bool, error) {
	return rowExists(ctx, tx, `
		SELECT 1 FROM users
		WHERE organization_id = $1 AND id <> $2 AND disabled_at IS NULL AND 'admin' = ANY(roles)
		LIMIT 1
	`, s.organizationID, userID)
}

// revokeSessions ends the user's sessions except the one whose hash is keep
// (empty keeps none) and returns the hashes to drop from the session cache.
// The caller holds the user's row lock.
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
