package postgres

import (
	"strings"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/control/storetest"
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
	if _, err := store.UpdateUser(admin.In(t.Context()), user.ID, control.UserPatch{Disabled: &disabled}); err != nil {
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

	// A change that holds the row lock, uncommitted, while the session is
	// issued: the sign-in must be seen waiting for it, and then see the row
	// the change left.
	for name, change := range map[string]struct {
		statement string
		args      []any
	}{
		"a disable":        {`UPDATE users SET disabled_at = now() WHERE id = $1`, []any{analyst.ID}},
		"a password reset": {`UPDATE users SET password_hash = $2 WHERE id = $1`, []any{analyst.ID, string(newHash)}},
	} {
		t.Run(name, func(t *testing.T) {
			worker := newWorker(t, store)
			writer := beginLocked(t, store, change.statement, change.args...)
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

// The time is read once the sign-in holds the user's row: a sign-in that waits
// for a writer of the row records when it got the row, and its session
// expires a TTL after that.
func TestPostgresSignInRecordsTheTimeItGotTheUserRow(t *testing.T) {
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
	writer := beginLocked(t, store, `SELECT 1 FROM users WHERE id = $1 FOR UPDATE`, person.ID)
	var session control.Session
	var user control.User
	signIn := pending(func() error {
		var err error
		session, user, err = worker.issueSession(ctx, verified)
		return err
	})
	requireBlocked(t, store, "the sign-in", writer, worker, signIn)
	gotRow := waitStarted.Add(5 * time.Minute)
	clock.Set(gotRow)
	if err := writer.tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := requireFinished(t, "the sign-in", signIn); err != nil {
		t.Fatal(err)
	}

	if stored := storedSignIn(t, store, person.ID); !stored.Equal(gotRow) || !user.LastLoginAt.Equal(gotRow) {
		t.Fatalf("the sign-in must record %v, the stored time is %v and the answer %v", gotRow, stored, user.LastLoginAt)
	}
	if want := gotRow.Add(store.sessionTTL); !session.ExpiresAt.Equal(want) || !storedExpiry(t, store, session.Token).Equal(want) {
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
