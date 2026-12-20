package entitlements

import (
	"context"
	"database/sql"
	"encoding/json"
	"slices"

	"github.com/ohmyrasp/control-plane/internal/control"
)

// The aggregate reads current entitlements with the user/session row. A restricted account
// stays restricted when its last application disappears.
const scopeColumn = `CASE WHEN u.scope_restricted THEN COALESCE((SELECT json_agg(sc.application_id ORDER BY sc.application_id)
    FROM user_application_scopes sc JOIN applications a ON a.id=sc.application_id WHERE sc.user_id=u.id AND a.deleted_at IS NULL), '[]'::json)::text ELSE '"all"' END`
const UserColumns = `u.id, u.revision, u.email, u.name, u.password_hash, to_json(u.roles)::text, u.created_at, u.updated_at, u.disabled_at, u.last_login_at, ` + scopeColumn

// Replace stores the user's access in the caller's user-write transaction:
// the mode on its own, then the listed applications. Selected with no
// applications stays restricted to nothing. Ids that do not name a live
// application are refused as a whole.
func Replace(ctx context.Context, tx *sql.Tx, userID string, access control.UserAccess) error {
	selected := access.Mode == control.AccessSelected
	ids := slices.Clone(access.ApplicationIDs)
	if !selected {
		ids = nil
	}
	slices.Sort(ids)
	ids = slices.Compact(ids)
	if !control.StorableApplicationIDs(ids) {
		return control.UnknownApplications()
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM user_application_scopes WHERE user_id=$1`, userID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE users SET scope_restricted=$2 WHERE id=$1`, userID, selected); err != nil {
		return err
	}
	if len(ids) == 0 {
		return nil
	}
	result, err := tx.ExecContext(ctx, `INSERT INTO user_application_scopes(user_id,application_id)
        SELECT $1,id FROM applications WHERE id=ANY($2::text[]) AND deleted_at IS NULL`, userID, ids)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n != int64(len(ids)) {
		return control.UnknownApplications()
	}
	return nil
}

// AllLive reports whether every id names a live application.
func AllLive(ctx context.Context, tx *sql.Tx, ids []string) (bool, error) {
	ids = slices.Clone(ids)
	slices.Sort(ids)
	ids = slices.Compact(ids)
	if len(ids) == 0 {
		return true, nil
	}
	if !control.StorableApplicationIDs(ids) {
		return false, nil
	}
	var live int
	err := tx.QueryRowContext(ctx, `SELECT count(*) FROM applications WHERE id = ANY($1::text[]) AND deleted_at IS NULL`, ids).Scan(&live)
	return live == len(ids), err
}

func ScanUser(row interface{ Scan(...any) error }) (control.User, error) {
	var user control.User
	var roles, scope string
	if err := row.Scan(&user.ID, &user.Revision, &user.Email, &user.Name, &user.PasswordHash, &roles, &user.CreatedAt, &user.UpdatedAt, &user.DisabledAt, &user.LastLoginAt, &scope); err != nil {
		return control.User{}, err
	}
	if err := json.Unmarshal([]byte(roles), &user.Roles); err != nil {
		return control.User{}, err
	}
	if err := json.Unmarshal([]byte(scope), &user.Applications); err != nil {
		return control.User{}, err
	}
	return user, nil
}
