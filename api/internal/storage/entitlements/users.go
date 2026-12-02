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
    FROM user_application_scopes sc JOIN applications a ON a.id=sc.application_id WHERE sc.user_id=u.id AND a.deleted_at IS NULL), '[]'::json)::text ELSE 'null' END`
const UserColumns = `u.id, u.email, u.name, u.password_hash, to_json(u.roles)::text, u.created_at, u.updated_at, u.disabled_at, ` + scopeColumn

// Replace atomically validates the entire grant set in the caller's user-write transaction.
func Replace(ctx context.Context, tx *sql.Tx, org string, user *control.User, ids []string) error {
	ids = slices.Clone(ids)
	slices.Sort(ids)
	ids = slices.Compact(ids)
	if _, err := tx.ExecContext(ctx, `DELETE FROM user_application_scopes WHERE user_id=$1`, user.ID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE users SET scope_restricted=$2 WHERE id=$1`, user.ID, len(ids) > 0); err != nil {
		return err
	}
	user.AllowedApplicationIDs = nil
	if len(ids) == 0 {
		return nil
	}
	result, err := tx.ExecContext(ctx, `INSERT INTO user_application_scopes(user_id,application_id)
        SELECT $1,id FROM applications WHERE id=ANY($2::text[]) AND organization_id=$3 AND deleted_at IS NULL`, user.ID, ids, org)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n != int64(len(ids)) {
		return control.ErrInvalid
	}
	user.AllowedApplicationIDs = ids
	return nil
}

func ScanUser(row interface{ Scan(...any) error }) (control.User, error) {
	var user control.User
	var roles, scope string
	if err := row.Scan(&user.ID, &user.Email, &user.Name, &user.PasswordHash, &roles, &user.CreatedAt, &user.UpdatedAt, &user.DisabledAt, &scope); err != nil {
		return control.User{}, err
	}
	if err := json.Unmarshal([]byte(roles), &user.Roles); err != nil {
		return control.User{}, err
	}
	if err := json.Unmarshal([]byte(scope), &user.AllowedApplicationIDs); err != nil {
		return control.User{}, err
	}
	return user, nil
}
