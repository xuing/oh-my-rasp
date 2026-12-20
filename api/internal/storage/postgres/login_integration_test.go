package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/storage/migrations"
	"github.com/ohmyrasp/control-plane/internal/storage/pgtest"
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

// The accounts stored before account keys are keyed when the store starts,
// by control.AccountKey, whatever the database's case folding. Here it is
// that of a database under the C locale, which folds only ASCII letters:
// "Ünit@…" and "ünit@…" could be two accounts, and "ädmin@…" did not find
// "Ädmin@…". Accounts that share a key stop the start, named, with no account
// keyed; once one of them has another email, the next start keys them all,
// and an account an older release inserted since. From then on the key alone
// names an account, in sign-in and creation. An email that names no account
// keeps no key.
//
// The key follows the email on every start, not only the first: an account
// inserted without a key that shares the key of one already keyed stops the
// start too, and the administrator may give either of them another email.
// Given to the keyed one, its key becomes the one its new email names, and
// the other takes the key it gave up.
func TestPostgresKeysTheAccountsStoredBeforeKeys(t *testing.T) {
	ctx := t.Context()
	dsn := os.Getenv("OHMYRASP_POSTGRES_TEST_DSN")
	if dsn == "" {
		t.Skip("set OHMYRASP_POSTGRES_TEST_DSN to run postgres integration tests")
	}
	owner := must(sql.Open("pgx", dsn))
	t.Cleanup(func() { _ = owner.Close() })
	var name string
	if err := owner.QueryRowContext(ctx, `SELECT current_database()`).Scan(&name); err != nil {
		t.Fatal(err)
	}
	name = fmt.Sprintf("%s_c_locale_%d", name, time.Now().UnixNano())
	if _, err := owner.ExecContext(ctx, `CREATE DATABASE `+name+` TEMPLATE template0 ENCODING 'UTF8' LC_COLLATE 'C' LC_CTYPE 'C'`); err != nil {
		t.Fatalf("create a database under the C locale: %v", err)
	}
	t.Cleanup(func() { _, _ = owner.ExecContext(context.Background(), `DROP DATABASE `+name+` WITH (FORCE)`) })
	target := must(url.Parse(dsn))
	target.Path = "/" + name
	db := must(sql.Open("pgx", target.String()))
	t.Cleanup(func() { _ = db.Close() })
	if err := pgtest.EnsureCitext(ctx, db, migrations.PostgresMigrationLockID); err != nil {
		t.Fatalf("install citext: %v", err)
	}
	all, err := migrations.List(migrations.Postgres)
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(all, func(m migrations.Migration) bool { return strings.HasSuffix(m.Name, "_store_account_keys.sql") })
	if i < 0 {
		t.Fatal("account key migration not found")
	}
	migrate := func(pending []migrations.Migration) {
		for _, migration := range pending {
			if _, err := db.ExecContext(ctx, migration.SQL); err != nil {
				t.Fatalf("run %s: %v", migration.Name, err)
			}
		}
	}
	hash := string(must(bcrypt.GenerateFromPassword([]byte(integrationAdminPassword), bcrypt.MinCost)))
	insert := func(id string, email string) {
		if _, err := db.ExecContext(ctx, `
			INSERT INTO users (id, organization_id, email, name, password_hash, roles)
			VALUES ($1, 'org_default', $2, $1, $3, ARRAY['admin'])
		`, id, email, hash); err != nil {
			t.Fatalf("store %s as an older release did: %v", email, err)
		}
	}
	migrate(all[:i])
	if _, err := db.ExecContext(ctx, `
		INSERT INTO installation_state (id) VALUES (TRUE);
		INSERT INTO organizations (id, name) VALUES ('org_default', 'Default Organization');
	`); err != nil {
		t.Fatal(err)
	}
	insert("usr_admin", "Ädmin@Example.Test")
	insert("usr_twin_a", "Ünit@example.test")
	insert("usr_twin_b", "ünit@example.test")
	insert("usr_unnamed", "unnamed.example.test")
	migrate(all[i:])
	keys := func() map[string]string {
		rows, err := db.QueryContext(ctx, `SELECT id, coalesce(account_key, '(none)') FROM users`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		keys := map[string]string{}
		for rows.Next() {
			var id, key string
			if err := rows.Scan(&id, &key); err != nil {
				t.Fatal(err)
			}
			keys[id] = key
		}
		return keys
	}

	start := func() error {
		return must(NewStore(db, time.Now).WithBootstrapAdmin("admin@ohmyrasp.local", integrationAdminPassword, "Default Admin")).EnsureSeedData(ctx)
	}
	err = start()
	if want := `"ünit@example.test" is the key of usr_twin_a <Ünit@example.test>, usr_twin_b <ünit@example.test>;`; err == nil || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), "usr_admin") {
		t.Fatalf("start with two accounts of one key: expected an error naming them, %s, and no other, got %v", want, err)
	}
	unkeyed := map[string]string{"usr_admin": "(none)", "usr_twin_a": "(none)", "usr_twin_b": "(none)", "usr_unnamed": "(none)"}
	if got := keys(); !maps.Equal(got, unkeyed) {
		t.Fatalf("a refused start must key no account, got %v", got)
	}

	if _, err := db.ExecContext(ctx, `UPDATE users SET email = 'unit-b@example.test' WHERE id = 'usr_twin_b'`); err != nil {
		t.Fatal(err)
	}
	insert("usr_late", "Late@Example.Test")
	if err := start(); err != nil {
		t.Fatalf("start once every key is one account's: %v", err)
	}
	want := map[string]string{"usr_admin": "ädmin@example.test", "usr_twin_a": "ünit@example.test", "usr_twin_b": "unit-b@example.test", "usr_late": "late@example.test", "usr_unnamed": "(none)"}
	if got := keys(); !maps.Equal(got, want) {
		t.Fatalf("expected the accounts keyed %v, got %v", want, got)
	}

	store := must(NewStore(db, time.Now).WithBootstrapAdmin("admin@ohmyrasp.local", integrationAdminPassword, "Default Admin"))
	for email, id := range map[string]string{"ädmin@example.test": "usr_admin", " ÄDMIN@EXAMPLE.TEST\n": "usr_admin", "ÜNIT@example.test": "usr_twin_a", "late@example.test": "usr_late"} {
		if _, user, err := store.Login(ctx, email, integrationAdminPassword); err != nil || user.ID != id {
			t.Errorf("sign-in with %q: expected %s, got %q, %v", email, id, user.ID, err)
		}
	}
	for _, email := range []string{"ädmin@example.test", "Ünit@Example.Test", "Unit-B@example.test"} {
		_, err := store.CreateUser(ctx, "usr_admin", control.User{Name: "Twin", Email: email, Roles: []control.Role{control.RoleViewer}}, integrationAdminPassword)
		if !errors.Is(err, control.ErrUserEmailTaken) {
			t.Errorf("create %q: expected %v, got %v", email, control.ErrUserEmailTaken, err)
		}
	}

	insert("usr_newcomer", "ÄDMIN@example.test")
	err = start()
	if want := `"ädmin@example.test" is the key of usr_admin <Ädmin@Example.Test>, usr_newcomer <ÄDMIN@example.test>;`; err == nil || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), "usr_twin") {
		t.Fatalf("start with an unkeyed account of a keyed account's key: expected an error naming them, %s, and no other, got %v", want, err)
	}
	want["usr_newcomer"] = "(none)"
	if got := keys(); !maps.Equal(got, want) {
		t.Fatalf("a refused start must change no key: expected %v, got %v", want, got)
	}
	if _, err := db.ExecContext(ctx, `
		UPDATE users SET email = 'Root@Example.Test' WHERE id = 'usr_admin';
		UPDATE users SET email = 'unit-b.example.test' WHERE id = 'usr_twin_b';
	`); err != nil {
		t.Fatal(err)
	}
	if err := start(); err != nil {
		t.Fatalf("start once the keyed account has another email: %v", err)
	}
	want["usr_admin"], want["usr_newcomer"], want["usr_twin_b"] = "root@example.test", "ädmin@example.test", "(none)"
	if got := keys(); !maps.Equal(got, want) {
		t.Fatalf("expected every key to follow its account's email, %v, got %v", want, got)
	}
	for email, id := range map[string]string{"ROOT@example.test": "usr_admin", "Ädmin@example.test": "usr_newcomer"} {
		if _, user, err := store.Login(ctx, email, integrationAdminPassword); err != nil || user.ID != id {
			t.Errorf("sign-in with %q: expected %s, got %q, %v", email, id, user.ID, err)
		}
	}
	if _, _, err := store.Login(ctx, "unit-b@example.test", integrationAdminPassword); !errors.Is(err, control.ErrInvalidCredentials) {
		t.Errorf("sign-in with the email an account no longer has: expected %v, got %v", control.ErrInvalidCredentials, err)
	}
}
