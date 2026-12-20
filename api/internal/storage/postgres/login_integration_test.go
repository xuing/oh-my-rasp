package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/control/storetest"
	"github.com/ohmyrasp/control-plane/internal/storage/migrations"
	"github.com/ohmyrasp/control-plane/internal/storage/pgtest"
	"github.com/ohmyrasp/control-plane/internal/testenv"
	"golang.org/x/crypto/bcrypt"
)

func createLoginTestUser(t *testing.T, store *Store, admin storetest.Actor) control.User {
	t.Helper()
	user, err := store.CreateUser(admin.In(t.Context()), control.NewUser{
		Name: "Analyst", Email: control.NewID("analyst") + "@example.test", Password: "analyst-password",
		Roles: []control.Role{control.RoleViewer}, Access: control.UserAccess{Mode: control.AccessAll},
	})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	return user
}

func disableUser(t *testing.T, store *Store, admin storetest.Actor, user control.User) {
	t.Helper()
	disabled := true
	if _, err := storetest.EditUser(admin.In(t.Context()), store, user.ID, control.UserPatch{Disabled: &disabled}); err != nil {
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

	// A change made under the installation lock, uncommitted, while the
	// session is issued: the sign-in must be seen waiting for it, and then see
	// the row the change left.
	for name, change := range map[string]struct {
		statement string
		args      []any
	}{
		"a disable":        {`UPDATE users SET disabled_at = now() WHERE id = $1`, []any{analyst.ID}},
		"a password reset": {`UPDATE users SET password_hash = $2 WHERE id = $1`, []any{analyst.ID, string(newHash)}},
	} {
		t.Run(name, func(t *testing.T) {
			worker := newWorker(t, store)
			writer := holdInstallation(t, store)
			writer.exec(t, change.statement, change.args...)
			signIn := pending(func() error {
				_, _, err := worker.issueSession(ctx, verified)
				return err
			})
			requireBlocked(t, store, "the session issue", writer, worker, signIn)
			if err := writer.tx.Commit(); err != nil {
				t.Fatalf("commit the change: %v", err)
			}
			if err := requireFinished(t, "the session issue", signIn); err != control.ErrInvalidCredentials {
				t.Fatalf("%s committed during the issue must win, got %v", name, err)
			}
			if n := countSessions(t, store, analyst.ID); n != 0 {
				t.Fatalf("expected no sessions for the user, found %d", n)
			}
			if never := countRows(t, store, `SELECT count(*) FROM users WHERE id = $1 AND last_login_at IS NULL`, analyst.ID); never != 1 {
				t.Fatal("a refused sign-in must not be recorded")
			}
			// The next case starts from the original account.
			if _, err := store.db.ExecContext(ctx, `UPDATE users SET disabled_at = NULL, password_hash = $2 WHERE id = $1`, analyst.ID, verified.PasswordHash); err != nil {
				t.Fatalf("restore the account: %v", err)
			}
		})
	}
}

func storedSignIn(t *testing.T, store *Store, userID string) time.Time {
	t.Helper()
	var at time.Time
	if err := store.db.QueryRowContext(t.Context(), `SELECT last_login_at FROM users WHERE id = $1`, userID).Scan(&at); err != nil {
		t.Fatal(err)
	}
	return at
}

func storedExpiry(t *testing.T, store *Store, token string) time.Time {
	t.Helper()
	var at time.Time
	if err := store.db.QueryRowContext(t.Context(), `SELECT expires_at FROM sessions WHERE token_hash = $1`, hashSecret(token)).Scan(&at); err != nil {
		t.Fatal(err)
	}
	return at
}

// A sign-in that stalls before its transaction (here, for a pooled
// connection) and then runs after a later one has committed must not
// overwrite the later time with the one it would have recorded earlier. Each
// session expires a TTL after the time its own sign-in ended up recording.
func TestPostgresStalledSignInDoesNotMoveTheLastSignInBackwards(t *testing.T) {
	store, admin := openScratchStore(t)
	ctx := t.Context()
	person := createLoginTestUser(t, store, admin)
	verified, err := store.userByAccountKey(ctx, person.Email)
	if err != nil {
		t.Fatal(err)
	}

	stalled := newWorker(t, store)
	only, err := stalled.db.Conn(ctx) // the worker's only connection
	if err != nil {
		t.Fatal(err)
	}
	var earlierSession control.Session
	var earlierUser control.User
	earlier := pending(func() error {
		var err error
		earlierSession, earlierUser, err = stalled.issueSession(ctx, verified)
		return err
	})
	for deadline := time.Now().Add(10 * time.Second); stalled.db.Stats().WaitCount == 0; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the first sign-in never reached its wait for a connection")
		}
	}
	laterSession, laterUser, err := store.Login(ctx, person.Email, "analyst-password")
	if err != nil {
		t.Fatal(err)
	}
	if err := only.Close(); err != nil {
		t.Fatal(err)
	}
	if err := requireFinished(t, "the stalled sign-in", earlier); err != nil {
		t.Fatal(err)
	}

	stored := storedSignIn(t, store, person.ID)
	if stored.Before(*laterUser.LastLoginAt) {
		t.Fatalf("the later sign-in recorded %v, then the stalled one moved it back to %v", laterUser.LastLoginAt, stored)
	}
	if !stored.Equal(*earlierUser.LastLoginAt) {
		t.Fatalf("the stalled sign-in must report the time the account holds, %v, not %v", stored, earlierUser.LastLoginAt)
	}
	for name, signIn := range map[string]struct {
		session control.Session
		user    control.User
	}{"the stalled sign-in": {earlierSession, earlierUser}, "the later sign-in": {laterSession, laterUser}} {
		if want, got := signIn.user.LastLoginAt.Add(store.sessionTTL), storedExpiry(t, store, signIn.session.Token); !got.Equal(want) {
			t.Fatalf("%s: its session must expire a TTL after the time it recorded, %v, got %v", name, want, got)
		}
		if !signIn.session.ExpiresAt.Equal(storedExpiry(t, store, signIn.session.Token)) {
			t.Fatalf("%s: the session it returned must expire when the stored one does", name)
		}
	}
}

// The time is read once the sign-in holds the installation lock: a sign-in
// that waits for a writer records when it got the lock, and its session
// expires a TTL after that.
func TestPostgresSignInRecordsTheTimeItGotTheLock(t *testing.T) {
	waitStarted := time.Date(2026, 12, 19, 9, 0, 0, 0, time.UTC)
	clock := storetest.NewClock(waitStarted)
	store, admin := openScratchStoreWith(t, clock.Now, integrationAdminPassword)
	ctx := t.Context()
	person := createLoginTestUser(t, store, admin)
	verified, err := store.userByAccountKey(ctx, person.Email)
	if err != nil {
		t.Fatal(err)
	}

	worker := newWorker(t, store)
	writer := holdInstallation(t, store)
	var session control.Session
	var user control.User
	signIn := pending(func() error {
		var err error
		session, user, err = worker.issueSession(ctx, verified)
		return err
	})
	requireBlocked(t, store, "the sign-in", writer, worker, signIn)
	gotLock := waitStarted.Add(5 * time.Minute)
	clock.Set(gotLock)
	if err := writer.tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := requireFinished(t, "the sign-in", signIn); err != nil {
		t.Fatal(err)
	}

	if stored := storedSignIn(t, store, person.ID); !stored.Equal(gotLock) || !user.LastLoginAt.Equal(gotLock) {
		t.Fatalf("the sign-in must record %v, the stored time is %v and the answer %v", gotLock, stored, user.LastLoginAt)
	}
	if want := gotLock.Add(store.sessionTTL); !session.ExpiresAt.Equal(want) || !storedExpiry(t, store, session.Token).Equal(want) {
		t.Fatalf("the session must expire at %v, got %v (stored %v)", want, session.ExpiresAt, storedExpiry(t, store, session.Token))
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
	dsn := testenv.Require(t, testenv.PostgresDSN)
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
	hash := string(must(bcrypt.GenerateFromPassword([]byte(integrationAdminPassword), bcrypt.MinCost)))
	insert := func(id string, email string) {
		if _, err := db.ExecContext(ctx, `
			INSERT INTO users (id, email, name, password_hash, roles)
			VALUES ($1, $2, $1, $3, ARRAY['admin'])
		`, id, email, hash); err != nil {
			t.Fatalf("store %s as an older release did: %v", email, err)
		}
	}
	if err := migrations.ApplyPostgresUpTo(ctx, db, all[i].Version-1); err != nil {
		t.Fatalf("migrate to the release before account keys: %v", err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO installation_state (id) VALUES (TRUE) ON CONFLICT (id) DO NOTHING`); err != nil {
		t.Fatal(err)
	}
	insert("usr_admin", "Ädmin@Example.Test")
	insert("usr_twin_a", "Ünit@example.test")
	insert("usr_twin_b", "ünit@example.test")
	insert("usr_unnamed", "unnamed.example.test")
	if err := migrations.Apply(ctx, db, migrations.Postgres); err != nil {
		t.Fatalf("migrate: %v", err)
	}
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
	admin := storetest.SignIn(t, store, "ädmin@example.test", integrationAdminPassword)
	for _, email := range []string{"ädmin@example.test", "Ünit@Example.Test", "Unit-B@example.test"} {
		_, err := store.CreateUser(admin.In(ctx), control.NewUser{Name: "Twin", Email: email, Password: integrationAdminPassword, Roles: []control.Role{control.RoleViewer}, Access: control.UserAccess{Mode: control.AccessAll}})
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
