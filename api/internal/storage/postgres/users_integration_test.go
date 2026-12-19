package postgres

import (
	"context"
	"errors"
	"slices"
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
	return openScratchStoreWith(t, time.Now, integrationAdminPassword)
}

// openScratchStoreWith is openScratchStore with a clock and the bootstrap
// administrator's password of the caller's choosing.
func openScratchStoreWith(t *testing.T, now func() time.Time, adminPassword string) (*Store, control.Actor) {
	t.Helper()
	store := must(NewStore(openScratchDB(t), now).WithBootstrapAdmin("admin@ohmyrasp.local", adminPassword, "Default Admin"))
	if err := store.EnsureSeedData(t.Context()); err != nil {
		t.Fatalf("seed: %v", err)
	}
	return store, storetest.SignIn(t, store, "admin@ohmyrasp.local", adminPassword)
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
		"administrators are checked": func(t *testing.T, s control.Store, a control.Actor) {
			storetest.UserAdministratorsAreChecked(t, s, a, newApplication(t, s, a))
		},
		"current password is compared whole": storetest.UserCurrentPasswordIsComparedWhole,
		"deletion clears author references": func(t *testing.T, s control.Store, a control.Actor) {
			storetest.UserDeletionClearsAuthorReferences(t, s, a, newApplication(t, s, a))
		},
		"search matches name or email":    storetest.UserSearchMatchesNameOrEmail,
		"results cannot change the store": storetest.UserResultsCannotChangeTheStore,
	} {
		t.Run(name, func(t *testing.T) {
			store, admin := openScratchStore(t)
			check(t, store, admin)
		})
	}
}

func newApplication(t *testing.T, store control.Store, actor control.Actor) string {
	t.Helper()
	app, err := store.CreateApplication(t.Context(), actor.UserID, control.Application{Name: "Scenario " + control.NewID("app")})
	if err != nil {
		t.Fatal(err)
	}
	return app.ID
}

func TestPostgresLegacyShortCurrentPasswordStillWorks(t *testing.T) {
	store, actor := openScratchStoreWith(t, time.Now, "short")
	storetest.UserLegacyShortCurrentPasswordStillWorks(t, store, actor, "short")
}

func TestPostgresRecordsTheLastSignIn(t *testing.T) {
	clock := storetest.NewClock(time.Date(2026, 12, 19, 9, 0, 0, 0, time.UTC))
	store, admin := openScratchStoreWith(t, clock.Now, integrationAdminPassword)
	storetest.UserRecordsTheLastSignIn(t, store, admin, clock)
}

func TestPostgresSessionsExpireAtTheirExpiryTime(t *testing.T) {
	clock := storetest.NewClock(time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC))
	store, admin := openScratchStoreWith(t, clock.Now, integrationAdminPassword)
	storetest.SessionsExpireAtTheirExpiryTime(t, store, admin, clock)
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

// Every privilege-changing mutation queues on the organization row. The test
// holds it FOR NO KEY UPDATE, which conflicts with the store's explicit lock
// but not with the key-share lock an insert's foreign key takes, so a change
// that lost its explicit lock does not wait.
func TestPostgresPrivilegeChangesWaitForTheOrganizationLock(t *testing.T) {
	for name, change := range userChanges {
		t.Run(name, func(t *testing.T) {
			store, admin := openScratchStore(t)
			target := storetest.NewUser(t, store, admin, []control.Role{control.RoleViewer}, storetest.AllApplications)
			worker := newWorker(t, store)
			first := beginLocked(t, store, `SELECT 1 FROM organizations WHERE id = $1 FOR NO KEY UPDATE`, store.organizationID)
			request := pending(func() error { return change(worker.Store, admin, target) })
			requireBlocked(t, store, "the change", first, worker, request)
			if err := first.tx.Commit(); err != nil {
				t.Fatal(err)
			}
			if err := requireFinished(t, "the change", request); err != nil {
				t.Fatalf("the change must complete once the lock is free: %v", err)
			}
		})
	}
}

// Two administrators who remove each other at the same moment never leave the
// organization without one: the second request finds its session revoked. Both
// requests are parked on the organization row, each proven to wait there on a
// backend of its own, before it is released, so they really overlap.
func TestPostgresAdministratorsRemovingEachOtherKeepOne(t *testing.T) {
	store, bootstrap := openScratchStore(t)
	ctx := t.Context()
	viewer := []control.Role{control.RoleViewer}
	yes := true
	removals := map[string]func(store *Store, actor control.Actor, target string) error{
		"demote": func(store *Store, actor control.Actor, target string) error {
			_, err := store.UpdateUser(ctx, actor, target, control.UserPatch{Roles: &viewer})
			return err
		},
		"disable": func(store *Store, actor control.Actor, target string) error {
			_, err := store.UpdateUser(ctx, actor, target, control.UserPatch{Disabled: &yes})
			return err
		},
		"delete": func(store *Store, actor control.Actor, target string) error {
			return store.DeleteUser(ctx, actor, target)
		},
	}
	workerA, workerB := newWorker(t, store), newWorker(t, store)
	survivor := bootstrap
	for round := range 3 {
		for name, remove := range removals {
			other := storetest.NewUser(t, store, survivor, []control.Role{control.RoleAdmin}, storetest.AllApplications)
			a := survivor
			b := storetest.SignIn(t, store, other.Email, storetest.InitialPassword)

			organization := beginLocked(t, store, `SELECT 1 FROM organizations WHERE id = $1 FOR NO KEY UPDATE`, store.organizationID)
			removingB := pending(func() error { return remove(workerA.Store, a, b.UserID) })
			requireBlocked(t, store, "the first removal", organization, workerA, removingB)
			removingA := pending(func() error { return remove(workerB.Store, b, a.UserID) })
			requireBlocked(t, store, "the second removal", organization, workerB, removingA)
			if err := organization.tx.Commit(); err != nil {
				t.Fatal(err)
			}
			errA := requireFinished(t, "the first removal", removingB)
			errB := requireFinished(t, "the second removal", removingA)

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

	worker := newWorker(t, store)
	first := beginLocked(t, store, `SELECT 1 FROM organizations WHERE id = $1 FOR NO KEY UPDATE`, store.organizationID)
	request := pending(func() error {
		name := "Too late"
		_, err := worker.UpdateUser(ctx, stale, target.ID, control.UserPatch{Name: &name})
		return err
	})
	requireBlocked(t, store, "the request", first, worker, request)
	// While the request waits, the administrator is demoted and signed out.
	first.exec(t, `UPDATE users SET roles = '{viewer}' WHERE id = $1`, other.ID)
	first.exec(t, `UPDATE sessions SET revoked_at = now() WHERE user_id = $1`, other.ID)
	if err := first.tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := requireFinished(t, "the request", request); !errors.Is(err, control.ErrUnauthorized) {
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
			worker := newWorker(t, store)
			first := beginLocked(t, store, `SELECT 1 FROM users WHERE id = $1 FOR UPDATE`, person.ID)
			change := pending(func() error {
				return worker.ChangeOwnPassword(ctx, actor, storetest.InitialPassword, "brand-new-password")
			})
			requireBlocked(t, store, "the change", first, worker, change)
			first.exec(t, tc.interfere, person.ID)
			if err := first.tx.Commit(); err != nil {
				t.Fatal(err)
			}
			if err := requireFinished(t, "the change", change); !tc.want(err) {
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

// Deleting a user who authored records elsewhere works and keeps the records,
// with the author cleared.
func TestPostgresDeletingAnAuthorKeepsTheirRecords(t *testing.T) {
	store, admin := openScratchStore(t)
	ctx := t.Context()
	author := storetest.NewUser(t, store, admin, []control.Role{control.RoleAdmin}, storetest.AllApplications)
	policy, err := store.CreatePolicy(ctx, author.ID, control.PolicySet{Name: "Authored " + control.NewID("p")})
	if err != nil {
		t.Fatalf("create policy: %v", err)
	}
	// The author is recorded on the version, not on the policy.
	if _, err := store.AddPolicyVersion(ctx, author.ID, policy.ID, []control.Rule{{
		Name: "SQL", Hook: "sql", Algorithm: "sql_userinput", Action: "block", Severity: "high", Expression: `algorithm == "sql_userinput"`,
	}}); err != nil {
		t.Fatalf("add policy version: %v", err)
	}
	if countRows(t, store, `SELECT count(*) FROM policy_versions WHERE policy_id = $1 AND created_by = $2`, policy.ID, author.ID) != 1 {
		t.Fatal("the version must name its author before the deletion")
	}
	if err := store.DeleteUser(ctx, admin, author.ID); err != nil {
		t.Fatalf("delete the author: %v", err)
	}
	policies, err := store.ListPolicies(ctx)
	if err != nil || !slices.ContainsFunc(policies, func(p control.PolicySet) bool { return p.ID == policy.ID && len(p.Versions) == 1 }) {
		t.Fatalf("the policy and its version must outlive their author: %v", err)
	}
	if countRows(t, store, `SELECT count(*) FROM policy_versions WHERE policy_id = $1 AND created_by IS NULL`, policy.ID) != 1 {
		t.Fatal("the version must stay with its author cleared")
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

// Deleting a user cascades to their sessions and clears the events they
// recycled; each foreign key to users needs a usable index on its column to do
// that without scanning the table. The index must be valid and ready (a failed
// build leaves one that is neither), and a partial one must cover the lookup:
// only rows with a recycler can be cleared.
func TestPostgresUserReferencesAreIndexed(t *testing.T) {
	store, _ := openScratchStore(t)
	for _, want := range []struct{ table, column, predicate string }{
		{"sessions", "user_id", ""},
		{"event_ingest_outbox", "deleted_by", "(deleted_by IS NOT NULL)"},
	} {
		rows, err := store.db.QueryContext(t.Context(), `
			SELECT i.indisvalid, i.indisready, COALESCE(pg_get_expr(i.indpred, i.indrelid), '')
			FROM pg_constraint c
			JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = c.conkey[1]
			JOIN pg_index i ON i.indrelid = c.conrelid AND i.indkey[0] = c.conkey[1]
			WHERE c.contype = 'f' AND c.conrelid = $1::regclass AND c.confrelid = 'users'::regclass AND a.attname = $2
		`, want.table, want.column)
		if err != nil {
			t.Fatal(err)
		}
		indexes, covering := 0, 0
		for rows.Next() {
			var valid, ready bool
			var predicate string
			if err := rows.Scan(&valid, &ready, &predicate); err != nil {
				t.Fatal(err)
			}
			indexes++
			if !valid || !ready {
				t.Errorf("%s.%s: an index on the column is not usable (valid %v, ready %v)", want.table, want.column, valid, ready)
			}
			if predicate == want.predicate {
				covering++
			}
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		rows.Close()
		if indexes == 0 || covering == 0 {
			t.Errorf("%s.%s: the foreign key to users has no index with predicate %q (%d indexes on the column)", want.table, want.column, want.predicate, indexes)
		}
	}
}
