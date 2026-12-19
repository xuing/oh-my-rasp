package postgres

import (
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
	"golang.org/x/crypto/bcrypt"
)

func createLoginTestUser(t *testing.T, store *Store, admin control.Actor) control.User {
	t.Helper()
	user, err := store.CreateUser(t.Context(), admin, control.NewUser{
		Name: "Analyst", Email: control.NewID("analyst") + "@example.test", Password: "analyst-password",
		Roles: []control.Role{control.RoleViewer}, Access: control.UserAccess{Mode: control.AccessAll},
	})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	return user
}

func disableUser(t *testing.T, store *Store, admin control.Actor, user control.User) {
	t.Helper()
	disabled := true
	if _, err := store.UpdateUser(t.Context(), admin, user.ID, control.UserPatch{Disabled: &disabled}); err != nil {
		t.Fatalf("disable user: %v", err)
	}
}

func countSessions(t *testing.T, store *Store, userID string) int {
	t.Helper()
	var count int
	if err := store.db.QueryRowContext(t.Context(), `SELECT count(*) FROM sessions WHERE user_id = $1`, userID).Scan(&count); err != nil {
		t.Fatalf("count sessions: %v", err)
	}
	return count
}

func TestPostgresLoginAnswersEveryBadCredentialAlike(t *testing.T) {
	store, admin := openSeededActor(t)
	ctx := t.Context()
	analyst := createLoginTestUser(t, store, admin)
	if _, user, err := store.Login(ctx, analyst.Email, "analyst-password"); err != nil || user.PasswordHash != "" {
		t.Fatalf("valid sign-in must succeed without exposing the hash: %v", err)
	}
	disableUser(t, store, admin, analyst)
	for _, tc := range []struct{ name, email, password string }{
		{"unknown email", control.NewID("nobody") + "@example.test", "analyst-password"},
		{"wrong password", "admin@ohmyrasp.local", "not-the-password"},
		{"disabled user", analyst.Email, "analyst-password"},
		{"email with a NUL", "admin@ohmyrasp.local\x00", "change-me"},
		{"email with a control character", "bad\x1bemail", "analyst-password"},
		{"email that is not UTF-8", "bad\xffemail", "analyst-password"},
	} {
		if _, _, err := store.Login(ctx, tc.email, tc.password); err != control.ErrInvalidCredentials {
			t.Errorf("%s: expected ErrInvalidCredentials, got %v", tc.name, err)
		}
	}
}

func TestPostgresSessionIssueRechecksTheVerifiedUser(t *testing.T) {
	store, admin := openSeededActor(t)
	ctx := t.Context()
	analyst := createLoginTestUser(t, store, admin)
	verified, err := store.userByEmail(ctx, analyst.Email)
	if err != nil {
		t.Fatalf("load user: %v", err)
	}

	newHash, err := bcrypt.GenerateFromPassword([]byte("a-new-password"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.ExecContext(ctx, `UPDATE users SET password_hash = $2 WHERE id = $1`, analyst.ID, string(newHash)); err != nil {
		t.Fatalf("change password: %v", err)
	}
	if _, _, err := store.issueSession(ctx, verified); err != control.ErrInvalidCredentials {
		t.Fatalf("a password changed after the check must win, got %v", err)
	}
	if _, err := store.db.ExecContext(ctx, `UPDATE users SET password_hash = $2 WHERE id = $1`, analyst.ID, verified.PasswordHash); err != nil {
		t.Fatalf("restore password: %v", err)
	}

	// A disable that holds the row lock while the session is issued: the
	// insert must wait for it and then see the disabled row.
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer rollback(tx)
	if _, err := tx.ExecContext(ctx, `UPDATE users SET disabled_at = now() WHERE id = $1`, analyst.ID); err != nil {
		t.Fatalf("disable user: %v", err)
	}
	issued := make(chan error, 1)
	go func() {
		_, _, err := store.issueSession(ctx, verified)
		issued <- err
	}()
	select {
	case err := <-issued:
		t.Fatalf("session issue did not wait for the concurrent disable: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit disable: %v", err)
	}
	if err := <-issued; err != control.ErrInvalidCredentials {
		t.Fatalf("a disable committed during the issue must win, got %v", err)
	}
	if n := countSessions(t, store, analyst.ID); n != 0 {
		t.Fatalf("expected no sessions for the user, found %d", n)
	}
}
