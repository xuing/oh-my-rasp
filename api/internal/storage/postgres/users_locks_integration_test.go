package postgres

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/control/storetest"
)

func (h heldLock) exec(t *testing.T, query string, args ...any) {
	t.Helper()
	if _, err := h.tx.ExecContext(t.Context(), query, args...); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
}

// userChanges are the four writes that lock the organization and re-validate
// who asks. Each takes the actor, the user it is about and what it needs.
var userChanges = map[string]func(store *Store, actor control.Actor, target control.User) error{
	"create": func(store *Store, actor control.Actor, _ control.User) error {
		_, err := store.CreateUser(context.Background(), actor, control.NewUser{Email: control.NewID("l") + "@example.test", Name: "L", Password: storetest.InitialPassword, Roles: []control.Role{control.RoleViewer}, Access: storetest.AllApplications})
		return err
	},
	"update": func(store *Store, actor control.Actor, target control.User) error {
		name := "Changed by a stale session"
		_, err := store.UpdateUser(context.Background(), actor, target.ID, control.UserPatch{Name: &name})
		return err
	},
	"reset": func(store *Store, actor control.Actor, target control.User) error {
		return store.ResetUserPassword(context.Background(), actor, target.ID, "another-password")
	},
	"delete": func(store *Store, actor control.Actor, target control.User) error {
		return store.DeleteUser(context.Background(), actor, target.ID)
	},
}

// A session revoked while its request waits for the actor's user row refuses
// the request. The wait is for the row, not the session: the revoking
// transaction commits the revocation together with the release of that row.
func TestPostgresSessionRevokedWhileWaitingForTheActorRow(t *testing.T) {
	for name, change := range userChanges {
		t.Run(name, func(t *testing.T) {
			store, admin := openScratchStore(t)
			// A second session of the same administrator, which the first
			// one's password change is about to revoke.
			stale := storetest.SignIn(t, store, "admin@ohmyrasp.local", integrationAdminPassword)
			target := storetest.NewUser(t, store, admin, []control.Role{control.RoleViewer}, storetest.AllApplications)
			users := countRows(t, store, `SELECT count(*) FROM users`)
			var hashBefore string
			if err := store.db.QueryRowContext(t.Context(), `SELECT password_hash FROM users WHERE id = $1`, target.ID).Scan(&hashBefore); err != nil {
				t.Fatal(err)
			}

			worker := newWorker(t, store)
			first := beginLocked(t, store, `SELECT 1 FROM users WHERE id = $1 FOR UPDATE`, admin.UserID)
			request := pending(func() error { return change(worker.Store, stale, target) })
			requireBlocked(t, store, "the request", first, worker, request)
			first.exec(t, `UPDATE sessions SET revoked_at = now() WHERE token_hash = $1`, hashSecret(stale.SessionToken))
			if err := first.tx.Commit(); err != nil {
				t.Fatal(err)
			}

			if err := requireFinished(t, "the request", request); !errors.Is(err, control.ErrUnauthorized) {
				t.Fatalf("a session revoked while the request waited must be refused, got %v", err)
			}
			if got := countRows(t, store, `SELECT count(*) FROM users`); got != users {
				t.Fatalf("the refused request changed the number of users from %d to %d", users, got)
			}
			var hashAfter, name string
			if err := store.db.QueryRowContext(t.Context(), `SELECT password_hash, name FROM users WHERE id = $1`, target.ID).Scan(&hashAfter, &name); err != nil {
				t.Fatalf("the refused request removed the user: %v", err)
			}
			if hashAfter != hashBefore || name != target.Name {
				t.Fatal("the refused request changed the user")
			}
		})
	}
}

// Logout takes the user row the other writes take, so it cannot land between
// a request's session check and its change. A reset that already holds the
// actor's row finishes before the actor's logout does.
func TestPostgresLogoutWaitsForARequestOfTheSameUser(t *testing.T) {
	store, admin := openScratchStore(t)
	target := storetest.NewUser(t, store, admin, []control.Role{control.RoleViewer}, storetest.AllApplications)

	resetter, loggingOut := newWorker(t, store), newWorker(t, store)
	first := beginLocked(t, store, `SELECT 1 FROM users WHERE id = $1 FOR UPDATE`, target.ID)
	reset := pending(func() error {
		return resetter.ResetUserPassword(context.Background(), admin, target.ID, "another-password")
	})
	requireBlocked(t, store, "the reset", first, resetter, reset)
	logout := pending(func() error { return loggingOut.Logout(context.Background(), admin.SessionToken) })
	requireBlocked(t, store, "the logout", heldLock{pid: resetter.pid}, loggingOut, logout)
	if err := first.tx.Commit(); err != nil {
		t.Fatal(err)
	}

	if err := requireFinished(t, "the reset", reset); err != nil {
		t.Fatalf("the reset validated the session before the logout and must complete: %v", err)
	}
	if err := requireFinished(t, "the logout", logout); err != nil {
		t.Fatal(err)
	}
	if _, err := store.UserForToken(t.Context(), admin.SessionToken); !errors.Is(err, control.ErrUnauthorized) {
		t.Fatalf("the session must be gone after the logout, got %v", err)
	}
}

// installStatementBarrier makes every statement that updates the column wait,
// before it touches a row, for the advisory lock the returned key names. A test
// that holds the lock (SELECT pg_advisory_xact_lock) parks such a statement at
// that exact point, which no row or table lock can: the statement's own lock on
// the row comes after the barrier. The trigger lives in the test's schema.
func installStatementBarrier(t *testing.T, store *Store, table string, column string) int64 {
	t.Helper()
	key := rand.Int64()
	name := fmt.Sprintf("barrier_%d", key)
	for _, statement := range []string{
		fmt.Sprintf(`CREATE FUNCTION %s() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_advisory_xact_lock(%d); RETURN NULL; END $$`, name, key),
		fmt.Sprintf(`CREATE TRIGGER %s BEFORE UPDATE OF %s ON %s FOR EACH STATEMENT EXECUTE FUNCTION %s()`, name, column, table, name),
	} {
		if _, err := store.db.ExecContext(t.Context(), statement); err != nil {
			t.Fatalf("install the barrier: %v", err)
		}
	}
	return key
}

// The same for the self password change: logout cannot delete the session
// between the change's last session check and its update. The change is parked
// right after that check, before its UPDATE of the password starts; the logout
// must queue behind the user row the change already holds, and once both have
// run neither original token works and the new password does.
func TestPostgresLogoutWaitsForTheOwnPasswordChange(t *testing.T) {
	store, admin := openScratchStore(t)
	person := storetest.NewUser(t, store, admin, []control.Role{control.RoleViewer}, storetest.AllApplications)
	here := storetest.SignIn(t, store, person.Email, storetest.InitialPassword)
	elsewhere := storetest.SignIn(t, store, person.Email, storetest.InitialPassword)

	barrier := installStatementBarrier(t, store, "users", "password_hash")
	changer, loggingOut := newWorker(t, store), newWorker(t, store)
	parked := beginLocked(t, store, `SELECT pg_advisory_xact_lock($1)`, barrier)
	change := pending(func() error {
		return changer.ChangeOwnPassword(context.Background(), here, storetest.InitialPassword, "brand-new-password")
	})
	requireBlocked(t, store, "the password change", parked, changer, change)
	logout := pending(func() error { return loggingOut.Logout(context.Background(), here.SessionToken) })
	requireBlocked(t, store, "the logout", heldLock{pid: changer.pid}, loggingOut, logout)
	if err := parked.tx.Commit(); err != nil {
		t.Fatal(err)
	}

	if err := requireFinished(t, "the password change", change); err != nil {
		t.Fatalf("the change checked the session before the logout and must complete: %v", err)
	}
	if err := requireFinished(t, "the logout", logout); err != nil {
		t.Fatal(err)
	}
	for name, token := range map[string]string{"the session that changed the password": here.SessionToken, "the other session": elsewhere.SessionToken} {
		if _, err := store.UserForToken(t.Context(), token); !errors.Is(err, control.ErrUnauthorized) {
			t.Fatalf("%s must be unusable, got %v", name, err)
		}
	}
	if _, _, err := store.Login(t.Context(), person.Email, storetest.InitialPassword); !errors.Is(err, control.ErrInvalidCredentials) {
		t.Fatalf("the old password must not sign in, got %v", err)
	}
	storetest.SignIn(t, store, person.Email, "brand-new-password")
}

// Entitlement writes lock the applications they reference before any user
// row, in id order, so a writer that locks an application and then needs a
// user (a settings update, through updated_by) cannot deadlock with them.
func TestPostgresUserWritesLockApplicationsBeforeUsers(t *testing.T) {
	store, admin := openScratchStore(t)
	ctx := t.Context()
	var apps []string
	for range 2 {
		app, err := store.CreateApplication(ctx, admin.UserID, control.Application{Name: "Locked " + control.NewID("a")})
		if err != nil {
			t.Fatal(err)
		}
		apps = append(apps, app.ID)
	}
	slices.Sort(apps)
	first, last := apps[0], apps[1]
	target := storetest.NewUser(t, store, admin, []control.Role{control.RoleViewer}, storetest.AllApplications)
	grant := func(store *Store) error {
		_, err := store.UpdateUser(ctx, admin, target.ID, control.UserPatch{Access: &control.UserAccess{Mode: control.AccessSelected, ApplicationIDs: []string{last, first}}})
		return err
	}

	t.Run("waits for the last application before touching any user", func(t *testing.T) {
		worker := newWorker(t, store)
		settings := beginLocked(t, store, `SELECT 1 FROM applications WHERE id = $1 FOR UPDATE`, last)
		update := pending(func() error { return grant(worker.Store) })
		requireBlocked(t, store, "the grant", settings, worker, update)

		probe := beginLocked(t, store, `SELECT 1 FROM users WHERE id IN ($1, $2) FOR UPDATE NOWAIT`, admin.UserID, target.ID)
		_, err := probe.tx.ExecContext(ctx, `SELECT 1 FROM applications WHERE id = $1 FOR UPDATE NOWAIT`, first)
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "55P03" {
			t.Fatalf("the earlier application must already be locked while the later one is awaited, got %v", err)
		}
		_ = probe.tx.Rollback()
		if err := settings.tx.Commit(); err != nil {
			t.Fatal(err)
		}
		if err := requireFinished(t, "the grant", update); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("a writer that holds an application and needs the user does not deadlock", func(t *testing.T) {
		worker := newWorker(t, store)
		settings := beginLocked(t, store, `SELECT 1 FROM applications WHERE id = $1 FOR UPDATE`, last)
		update := pending(func() error { return grant(worker.Store) })
		requireBlocked(t, store, "the grant", settings, worker, update)
		// The foreign key of updated_by takes this lock on the author.
		settings.exec(t, `SELECT 1 FROM users WHERE id = $1 FOR KEY SHARE`, target.ID)
		if err := settings.tx.Commit(); err != nil {
			t.Fatal(err)
		}
		if err := requireFinished(t, "the grant", update); err != nil {
			t.Fatal(err)
		}
	})
}
