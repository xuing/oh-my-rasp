package postgres

import (
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/control/storetest"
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
	verified, err := store.userByEmail(ctx, person.Email)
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
	verified, err := store.userByEmail(ctx, person.Email)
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
