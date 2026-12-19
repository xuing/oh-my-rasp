package postgres

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/control/storetest"
)

// openSeededActor is openSeededStore with the bootstrap administrator signed in.
func openSeededActor(t *testing.T) (*Store, control.Actor) {
	t.Helper()
	store, _ := openSeededStore(t)
	return store, storetest.SignIn(t, store, "admin@ohmyrasp.local", integrationAdminPassword)
}

// openScratchStore is a store on a database of its own, whose only user is the
// bootstrap administrator, signed in.
func openScratchStore(t *testing.T) (*Store, control.Actor) {
	t.Helper()
	store := NewStore(openScratchDB(t), time.Now).WithBootstrapAdmin("admin@ohmyrasp.local", integrationAdminPassword, "Default Admin")
	if err := store.EnsureSeedData(t.Context()); err != nil {
		t.Fatalf("seed: %v", err)
	}
	return store, storetest.SignIn(t, store, "admin@ohmyrasp.local", integrationAdminPassword)
}

func TestPostgresUsers(t *testing.T) {
	for name, check := range map[string]func(*testing.T, control.Store, control.Actor){
		"emails are unique":                       storetest.UserEmailsAreUnique,
		"input is validated":                      storetest.UserInputIsValidated,
		"privilege changes need an admin":         storetest.UserPrivilegeChangesNeedAnAdministrator,
		"callers protect their own account":       storetest.UserCallersProtectTheirOwnAccount,
		"administrators cannot remove each other": storetest.AdministratorsCannotRemoveEachOther,
		"deletion keeps the identity":             storetest.UserDeletionKeepsTheirIdentityInAudit,
		"passwords change and revoke":             storetest.UserPasswordsChangeAndRevokeSessions,
		"disabling ends sessions":                 storetest.UserDisablingEndsSessions,
		"access is its own mode": func(t *testing.T, s control.Store, a control.Actor) {
			app, err := s.CreateApplication(t.Context(), a.UserID, control.Application{Name: "Access " + control.NewID("app")})
			if err != nil {
				t.Fatal(err)
			}
			storetest.UserAccessIsItsOwnMode(t, s, a, app.ID)
		},
	} {
		t.Run(name, func(t *testing.T) {
			store, admin := openScratchStore(t)
			check(t, store, admin)
		})
	}
}

// An account stored as restricted with no applications, which older releases
// wrote, keeps meaning "none": reading, listing and editing it never widen it.
func TestPostgresRestrictedAccountWithoutApplicationsStaysRestricted(t *testing.T) {
	store, admin := openScratchStore(t)
	ctx := t.Context()
	app, err := store.CreateApplication(ctx, admin.UserID, control.Application{Name: "Legacy"})
	if err != nil {
		t.Fatal(err)
	}
	person := storetest.NewUser(t, store, admin, []control.Role{control.RoleViewer}, storetest.SelectedApplications(app.ID))
	if _, err := store.db.ExecContext(ctx, `DELETE FROM user_application_scopes WHERE user_id = $1`, person.ID); err != nil {
		t.Fatal(err)
	}
	var restricted bool
	if err := store.db.QueryRowContext(ctx, `SELECT scope_restricted FROM users WHERE id = $1`, person.ID).Scan(&restricted); err != nil || !restricted {
		t.Fatalf("the mode must be stored apart from the list: %v, %v", restricted, err)
	}
	list, err := store.ListUsers(ctx, control.UserQuery{Search: person.Email})
	if err != nil || len(list) != 1 || list[0].AllowedApplicationIDs == nil || len(list[0].AllowedApplicationIDs) != 0 {
		t.Fatalf("a restricted account without applications must list as none: %#v, %v", list, err)
	}
	name := "Still restricted"
	renamed, err := store.UpdateUser(ctx, admin, person.ID, control.UserPatch{Name: &name})
	if err != nil || renamed.AllowedApplicationIDs == nil {
		t.Fatalf("an edit that does not name access must keep it: %#v, %v", renamed.AllowedApplicationIDs, err)
	}
	if has, err := store.HasRestrictedOperators(ctx); err != nil || !has {
		t.Fatalf("expected a restricted operator, got %v, %v", has, err)
	}
	// An application deleted later leaves the account restricted to nothing.
	app2, err := store.CreateApplication(ctx, admin.UserID, control.Application{Name: "Doomed"})
	if err != nil {
		t.Fatal(err)
	}
	other := storetest.NewUser(t, store, admin, []control.Role{control.RoleViewer}, storetest.SelectedApplications(app2.ID))
	if err := store.DeleteApplication(ctx, admin.UserID, app2.ID); err != nil {
		t.Fatal(err)
	}
	if read, err := store.UserForToken(ctx, storetest.SignIn(t, store, other.Email, storetest.InitialPassword).SessionToken); err != nil || read.AllowedApplicationIDs == nil || len(read.AllowedApplicationIDs) != 0 {
		t.Fatalf("deleting the last application must leave none, got %#v, %v", read.AllowedApplicationIDs, err)
	}
}

// Every privilege-changing mutation queues on the organization row.
func TestPostgresPrivilegeChangesWaitForTheOrganizationLock(t *testing.T) {
	changes := map[string]func(store *Store, admin control.Actor, target control.User) error{
		"create": func(store *Store, admin control.Actor, _ control.User) error {
			_, err := store.CreateUser(t.Context(), admin, control.NewUser{Email: control.NewID("l") + "@example.test", Name: "L", Password: storetest.InitialPassword, Roles: []control.Role{control.RoleViewer}, Access: storetest.AllApplications})
			return err
		},
		"update": func(store *Store, admin control.Actor, target control.User) error {
			name := "Locked out"
			_, err := store.UpdateUser(t.Context(), admin, target.ID, control.UserPatch{Name: &name})
			return err
		},
		"reset": func(store *Store, admin control.Actor, target control.User) error {
			return store.ResetUserPassword(t.Context(), admin, target.ID, "another-password")
		},
		"delete": func(store *Store, admin control.Actor, target control.User) error {
			return store.DeleteUser(t.Context(), admin, target.ID)
		},
	}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			store, admin := openScratchStore(t)
			ctx := t.Context()
			target := storetest.NewUser(t, store, admin, []control.Role{control.RoleViewer}, storetest.AllApplications)
			tx, err := store.db.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer rollback(tx)
			if _, err := tx.ExecContext(ctx, `SELECT 1 FROM organizations WHERE id = $1 FOR UPDATE`, store.organizationID); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- change(store, admin, target) }()
			select {
			case err := <-done:
				t.Fatalf("the change did not wait for the organization lock: %v", err)
			case <-time.After(300 * time.Millisecond):
			}
			if err := tx.Commit(); err != nil {
				t.Fatal(err)
			}
			if err := <-done; err != nil {
				t.Fatalf("the change must complete once the lock is free: %v", err)
			}
		})
	}
}

// Two administrators who remove each other at the same moment never leave the
// organization without one: the second request finds its session revoked.
func TestPostgresAdministratorsRemovingEachOtherKeepOne(t *testing.T) {
	store, bootstrap := openScratchStore(t)
	ctx := t.Context()
	viewer := []control.Role{control.RoleViewer}
	yes := true
	removals := map[string]func(actor control.Actor, target string) error{
		"demote": func(actor control.Actor, target string) error {
			_, err := store.UpdateUser(ctx, actor, target, control.UserPatch{Roles: &viewer})
			return err
		},
		"disable": func(actor control.Actor, target string) error {
			_, err := store.UpdateUser(ctx, actor, target, control.UserPatch{Disabled: &yes})
			return err
		},
		"delete": func(actor control.Actor, target string) error { return store.DeleteUser(ctx, actor, target) },
	}
	survivor := bootstrap
	for round := range 3 {
		for name, remove := range removals {
			other := storetest.NewUser(t, store, survivor, []control.Role{control.RoleAdmin}, storetest.AllApplications)
			a := survivor
			b := storetest.SignIn(t, store, other.Email, storetest.InitialPassword)
			var wg sync.WaitGroup
			start := make(chan struct{})
			var errA, errB error
			wg.Go(func() { <-start; errA = remove(a, b.UserID) })
			wg.Go(func() { <-start; errB = remove(b, a.UserID) })
			close(start)
			wg.Wait()
			if (errA == nil) == (errB == nil) {
				t.Fatalf("round %d %s: exactly one removal may succeed, got %v and %v", round, name, errA, errB)
			}
			loser := errA
			winner := b
			if errA == nil {
				loser, winner = errB, a
			}
			if !errors.Is(loser, control.ErrUnauthorized) {
				t.Fatalf("round %d %s: the loser's session must be gone, got %v", round, name, loser)
			}
			var active int
			if err := store.db.QueryRowContext(ctx, `SELECT count(*) FROM users WHERE disabled_at IS NULL AND 'admin' = ANY(roles)`).Scan(&active); err != nil || active != 1 {
				t.Fatalf("round %d %s: expected one active administrator, found %d (%v)", round, name, active, err)
			}
			if _, err := store.UserForToken(ctx, winner.SessionToken); err != nil {
				t.Fatalf("round %d %s: the winner must stay signed in: %v", round, name, err)
			}
			survivor = winner
		}
	}
}

// A change to the actor's own record that lands first revokes the request: the
// session is re-validated under the organization lock.
func TestPostgresRequestFromARevokedSessionChangesNothing(t *testing.T) {
	store, admin := openScratchStore(t)
	ctx := t.Context()
	other := storetest.NewUser(t, store, admin, []control.Role{control.RoleAdmin}, storetest.AllApplications)
	stale := storetest.SignIn(t, store, other.Email, storetest.InitialPassword)
	target := storetest.NewUser(t, store, admin, []control.Role{control.RoleViewer}, storetest.AllApplications)

	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer rollback(tx)
	if _, err := tx.ExecContext(ctx, `SELECT 1 FROM organizations WHERE id = $1 FOR UPDATE`, store.organizationID); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		name := "Too late"
		_, err := store.UpdateUser(ctx, stale, target.ID, control.UserPatch{Name: &name})
		done <- err
	}()
	// While the request waits, the administrator is demoted and signed out.
	if _, err := tx.ExecContext(ctx, `UPDATE users SET roles = '{viewer}' WHERE id = $1`, other.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE sessions SET revoked_at = now() WHERE user_id = $1`, other.ID); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, control.ErrUnauthorized) {
		t.Fatalf("a request authenticated before the revocation must be refused, got %v", err)
	}
	if got, _ := store.ListUsers(ctx, control.UserQuery{Search: target.Email}); len(got) != 1 || got[0].Name != target.Name {
		t.Fatalf("the refused request changed the user: %#v", got)
	}
}

// The self password change takes the user row first and re-validates the
// session and the current hash under it.
func TestPostgresOwnPasswordChangeRechecksUnderTheUserLock(t *testing.T) {
	store, admin := openScratchStore(t)
	ctx := t.Context()
	cases := map[string]struct {
		interfere string
		want      func(error) bool
	}{
		"session revoked":  {`UPDATE sessions SET revoked_at = now() WHERE user_id = $1`, func(err error) bool { return errors.Is(err, control.ErrUnauthorized) }},
		"password changed": {`UPDATE users SET password_hash = '$2a$10$7EqJtq98hPqEX7fNZaFWoOhi5BUyIxPqCPOMVyYGrmNuLZ7mnjC.a' WHERE id = $1`, func(err error) bool { return errors.Is(err, control.ErrInvalid) }},
		"user disabled":    {`UPDATE users SET disabled_at = now() WHERE id = $1`, func(err error) bool { return errors.Is(err, control.ErrUnauthorized) }},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			person := storetest.NewUser(t, store, admin, []control.Role{control.RoleViewer}, storetest.AllApplications)
			actor := storetest.SignIn(t, store, person.Email, storetest.InitialPassword)
			var before string
			if err := store.db.QueryRowContext(ctx, `SELECT password_hash FROM users WHERE id = $1`, person.ID).Scan(&before); err != nil {
				t.Fatal(err)
			}
			tx, err := store.db.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer rollback(tx)
			if _, err := tx.ExecContext(ctx, `SELECT 1 FROM users WHERE id = $1 FOR UPDATE`, person.ID); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- store.ChangeOwnPassword(ctx, actor, storetest.InitialPassword, "brand-new-password") }()
			select {
			case err := <-done:
				t.Fatalf("the change did not wait for the user lock: %v", err)
			case <-time.After(300 * time.Millisecond):
			}
			if _, err := tx.ExecContext(ctx, tc.interfere, person.ID); err != nil {
				t.Fatal(err)
			}
			if err := tx.Commit(); err != nil {
				t.Fatal(err)
			}
			if err := <-done; !tc.want(err) {
				t.Fatalf("unexpected result %v", err)
			}
			var after string
			if name != "password changed" {
				if err := store.db.QueryRowContext(ctx, `SELECT password_hash FROM users WHERE id = $1`, person.ID).Scan(&after); err != nil || after != before {
					t.Fatalf("the refused change must leave the hash alone (%v)", err)
				}
			}
		})
	}
}

// Mixed credential changes, revocations, sign-ins and privilege changes on the
// same accounts finish without a deadlock or an unexpected error.
func TestPostgresUserLocksNeverDeadlock(t *testing.T) {
	store, admin := openScratchStore(t)
	ctx := t.Context()
	person := storetest.NewUser(t, store, admin, []control.Role{control.RoleViewer}, storetest.AllApplications)
	actor := storetest.SignIn(t, store, person.Email, storetest.InitialPassword)
	var wg sync.WaitGroup
	var mu sync.Mutex
	var failures []error
	note := func(err error) {
		if err == nil || errors.Is(err, control.ErrUnauthorized) || errors.Is(err, control.ErrInvalid) || errors.Is(err, control.ErrInvalidCredentials) || errors.Is(err, control.ErrConflict) {
			return
		}
		mu.Lock()
		failures = append(failures, err)
		mu.Unlock()
	}
	passwords := []string{"first-password", "second-password"}
	for i := range 12 {
		wg.Go(func() { note(store.ChangeOwnPassword(ctx, actor, passwords[i%2], passwords[(i+1)%2])) })
		wg.Go(func() { note(store.ResetUserPassword(ctx, admin, person.ID, passwords[i%2])) })
		wg.Go(func() {
			disabled := i%2 == 0
			_, err := store.UpdateUser(ctx, admin, person.ID, control.UserPatch{Disabled: &disabled})
			note(err)
		})
		wg.Go(func() { _, _, err := store.Login(ctx, person.Email, passwords[i%2]); note(err) })
	}
	// An administrator editing their own record while changing their own
	// password: the first locks the actor row, the second the same row.
	boss := storetest.NewUser(t, store, admin, []control.Role{control.RoleAdmin}, storetest.AllApplications)
	bossActor := storetest.SignIn(t, store, boss.Email, storetest.InitialPassword)
	for range 12 {
		wg.Go(func() {
			name := "Boss " + control.NewID("n")
			_, err := store.UpdateUser(ctx, bossActor, boss.ID, control.UserPatch{Name: &name})
			note(err)
		})
		wg.Go(func() {
			note(store.ChangeOwnPassword(ctx, bossActor, storetest.InitialPassword, storetest.InitialPassword))
		})
	}
	wg.Wait()
	if len(failures) > 0 {
		t.Fatalf("unexpected errors: %v", failures)
	}
}

// Deleting a user who authored records elsewhere works and keeps the records.
func TestPostgresDeletingAnAuthorKeepsTheirRecords(t *testing.T) {
	store, admin := openScratchStore(t)
	ctx := t.Context()
	author := storetest.NewUser(t, store, admin, []control.Role{control.RoleAdmin}, storetest.AllApplications)
	policy, err := store.CreatePolicy(ctx, author.ID, control.PolicySet{Name: "Authored " + control.NewID("p")})
	if err != nil {
		t.Fatalf("create policy: %v", err)
	}
	if err := store.DeleteUser(ctx, admin, author.ID); err != nil {
		t.Fatalf("delete the author: %v", err)
	}
	policies, err := store.ListPolicies(ctx)
	if err != nil || !slices.ContainsFunc(policies, func(p control.PolicySet) bool { return p.ID == policy.ID }) {
		t.Fatalf("the policy must outlive its author: %v", err)
	}
}

// Revoking sessions evicts them from the session cache.
func TestPostgresUserChangesEvictCachedSessions(t *testing.T) {
	store, admin := openScratchStore(t)
	cache := newMemorySessionCache()
	store.WithSessionCache(cache)
	t.Cleanup(func() { store.sessionCache = nil })
	ctx := context.Background()
	person := storetest.NewUser(t, store, admin, []control.Role{control.RoleViewer}, storetest.AllApplications)
	actor := storetest.SignIn(t, store, person.Email, storetest.InitialPassword)
	hash := hashSecret(actor.SessionToken)
	if _, found, _ := cache.GetSessionUser(ctx, hash); !found {
		t.Fatal("expected the sign-in to cache the session")
	}
	name := "Renamed"
	if _, err := store.UpdateUser(ctx, admin, person.ID, control.UserPatch{Name: &name}); err != nil {
		t.Fatal(err)
	}
	if _, found, _ := cache.GetSessionUser(ctx, hash); !found {
		t.Fatal("a rename must keep the cached session")
	}
	if err := store.ResetUserPassword(ctx, admin, person.ID, "another-password"); err != nil {
		t.Fatal(err)
	}
	if _, found, _ := cache.GetSessionUser(ctx, hash); found {
		t.Fatal("a reset must evict the cached session")
	}
}
