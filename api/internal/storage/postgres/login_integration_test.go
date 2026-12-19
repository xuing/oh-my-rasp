package postgres

import (
	"strings"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
	"golang.org/x/crypto/bcrypt"
)

func createLoginTestUser(t *testing.T, store *Store, adminID string) control.User {
	t.Helper()
	user, err := store.CreateUser(t.Context(), adminID, control.User{
		Name: "Analyst", Email: control.NewID("analyst") + "@example.test", Roles: []control.Role{control.RoleViewer},
	}, "analyst-password")
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	return user
}

func disableUser(t *testing.T, store *Store, adminID string, user control.User) {
	t.Helper()
	disabledAt := time.Now()
	if _, err := store.UpdateUser(t.Context(), adminID, user.ID, control.User{Name: user.Name, Roles: user.Roles, DisabledAt: &disabledAt}); err != nil {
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
	store, adminID := openSeededStore(t)
	ctx := t.Context()
	analyst := createLoginTestUser(t, store, adminID)
	if _, user, err := store.Login(ctx, analyst.Email, "analyst-password"); err != nil || user.PasswordHash != "" {
		t.Fatalf("valid sign-in must succeed without exposing the hash: %v", err)
	}
	disableUser(t, store, adminID, analyst)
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
	store, adminID := openSeededStore(t)
	ctx := t.Context()
	analyst := createLoginTestUser(t, store, adminID)
	verified, err := store.userByAccountKey(ctx, analyst.Email)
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

// The Postgres bootstrap administrator is held to the invariant of every
// account email when the store takes it: an email no account can have is
// refused before anything is seeded.
func TestPostgresBootstrapAdministratorMustBeAnAccountEmail(t *testing.T) {
	longest := strings.Repeat("a", control.MaxAccountEmailLength-len("@example.test")) + "@example.test"
	for _, email := range []string{"a" + longest, "admin@example.test\n", "admin.example.test"} {
		if _, err := NewStore(nil, time.Now).WithBootstrapAdmin(email, integrationAdminPassword, "Admin"); err == nil {
			t.Errorf("bootstrap administrator email %q: expected an error", email)
		}
	}
}

// An administrator bootstrapped before account keys were stored kept the
// case of its configured email; it still signs in by its account key, as a
// CITEXT match alone would have let it, and the key, not the database's
// case folding, decides.
func TestPostgresSignsInABootstrapAdministratorStoredBeforeKeys(t *testing.T) {
	db := openScratchDB(t)
	ctx := t.Context()
	store := must(NewStore(db, time.Now).WithBootstrapAdmin("admin@ohmyrasp.local", integrationAdminPassword, "Default Admin"))
	if err := store.EnsureSeedData(ctx); err != nil {
		t.Fatalf("seed: %v", err)
	}
	const adminID = "usr_admin"
	if _, err := db.ExecContext(ctx, `UPDATE users SET email = 'Admin@OhMyRasp.Local' WHERE id = $1`, adminID); err != nil {
		t.Fatalf("store the email as an older release did: %v", err)
	}
	for _, email := range []string{"admin@ohmyrasp.local", "ADMIN@ohmyrasp.local", " Admin@OhMyRasp.Local\n"} {
		if _, admin, err := store.Login(ctx, email, integrationAdminPassword); err != nil || admin.ID != adminID {
			t.Errorf("sign-in with %q: expected %s, got %q, %v", email, adminID, admin.ID, err)
		}
	}
}
