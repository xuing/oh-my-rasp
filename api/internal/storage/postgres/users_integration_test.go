package postgres

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/control/storetest"
	"github.com/ohmyrasp/control-plane/internal/tenancy"
)

// openSeededActor is openSeededStore with the bootstrap administrator signed in.
func openSeededActor(t *testing.T) (*Store, storetest.Actor) {
	t.Helper()
	store, _ := openSeededStore(t)
	return store, storetest.SignIn(t, store, "admin@ohmyrasp.local", integrationAdminPassword)
}

// openScratchStore is a store on a database of its own, whose only user is the
// bootstrap administrator, signed in.
func openScratchStore(t *testing.T) (*Store, storetest.Actor) {
	t.Helper()
	return openScratchStoreWith(t, time.Now, integrationAdminPassword)
}

// openScratchStoreWith is openScratchStore with a clock and the bootstrap
// administrator's password of the caller's choosing.
func openScratchStoreWith(t *testing.T, now func() time.Time, adminPassword string) (*Store, storetest.Actor) {
	t.Helper()
	store := must(NewStore(openScratchDB(t), now).WithBootstrapAdmin("admin@ohmyrasp.local", adminPassword, "Default Admin"))
	if err := store.EnsureSeedData(t.Context()); err != nil {
		t.Fatalf("seed: %v", err)
	}
	return store, storetest.SignIn(t, store, "admin@ohmyrasp.local", adminPassword)
}

func TestPostgresUsers(t *testing.T) {
	for name, check := range map[string]func(*testing.T, control.Store, storetest.Actor){
		"emails are unique":                       userEmailsAreUnique,
		"input is validated":                      userInputIsValidated,
		"changes need a live session":             userChangesNeedALiveSession,
		"callers protect their own account":       userCallersProtectTheirOwnAccount,
		"administrators cannot remove each other": administratorsCannotRemoveEachOther,
		"deletion keeps the identity":             userDeletionKeepsTheirIdentityInAudit,
		"passwords change and revoke":             userPasswordsChangeAndRevokeSessions,
		"disabling ends sessions":                 userDisablingEndsSessions,
		"access is its own mode": func(t *testing.T, s control.Store, a storetest.Actor) {
			app, err := s.CreateApplication(a.In(t.Context()), control.Application{Name: "Access " + control.NewID("app")})
			if err != nil {
				t.Fatal(err)
			}
			userAccessIsItsOwnMode(t, s, a, app.ID)
		},
		"administrators are checked": func(t *testing.T, s control.Store, a storetest.Actor) {
			userAdministratorsAreChecked(t, s, a, newApplication(t, s, a))
		},
		"passwords are compared whole":    userPasswordsAreComparedWhole,
		"deletion keeps authored records": userDeletionKeepsAuthoredRecords,
		"search matches name or email":    userSearchMatchesNameOrEmail,
		"results cannot change the store": userResultsCannotChangeTheStore,
	} {
		t.Run(name, func(t *testing.T) {
			store, admin := openScratchStore(t)
			check(t, store, admin)
		})
	}
}

func newApplication(t *testing.T, store control.Store, actor storetest.Actor) string {
	t.Helper()
	app, err := store.CreateApplication(actor.In(t.Context()), control.Application{Name: "Scenario " + control.NewID("app")})
	if err != nil {
		t.Fatal(err)
	}
	return app.ID
}

// An account stored as restricted with no applications, which older releases
// wrote, keeps meaning "none": reading, listing and editing it never widen it.
func TestPostgresRestrictedAccountWithoutApplicationsStaysRestricted(t *testing.T) {
	store, admin := openScratchStore(t)
	ctx := t.Context()
	app, err := store.CreateApplication(admin.In(ctx), control.Application{Name: "Legacy"})
	if err != nil {
		t.Fatal(err)
	}
	person := newUser(t, store, admin, []control.Role{control.RoleViewer}, selectedApplications(app.ID))
	if _, err := store.db.ExecContext(ctx, `DELETE FROM user_application_scopes WHERE user_id = $1`, person.ID); err != nil {
		t.Fatal(err)
	}
	var restricted bool
	if err := store.db.QueryRowContext(ctx, `SELECT scope_restricted FROM users WHERE id = $1`, person.ID).Scan(&restricted); err != nil || !restricted {
		t.Fatalf("the mode must be stored apart from the list: %v, %v", restricted, err)
	}
	list, err := store.ListUsers(ctx, control.UserQuery{Search: person.Email})
	if err != nil || len(list) != 1 || list[0].Applications.IsAll() || len(list[0].Applications.IDs()) != 0 {
		t.Fatalf("a restricted account without applications must list as none: %#v, %v", list, err)
	}
	name := "Still restricted"
	renamed, err := storetest.EditUser(admin.In(ctx), store, person.ID, control.UserPatch{Name: &name})
	if err != nil || renamed.Applications.IsAll() {
		t.Fatalf("an edit that does not name access must keep it: %#v, %v", renamed.Applications, err)
	}
	if has, err := store.HasRestrictedOperators(ctx); err != nil || !has {
		t.Fatalf("expected a restricted operator, got %v, %v", has, err)
	}
	// An application deleted later leaves the account restricted to nothing.
	app2, err := store.CreateApplication(admin.In(ctx), control.Application{Name: "Doomed"})
	if err != nil {
		t.Fatal(err)
	}
	other := newUser(t, store, admin, []control.Role{control.RoleViewer}, selectedApplications(app2.ID))
	if err := store.DeleteApplication(admin.In(ctx), app2.ID); err != nil {
		t.Fatal(err)
	}
	if read, err := store.UserForToken(ctx, storetest.SignIn(t, store, other.Email, initialPassword).SessionToken); err != nil || read.Applications.IsAll() || len(read.Applications.IDs()) != 0 {
		t.Fatalf("deleting the last application must leave none, got %#v, %v", read.Applications, err)
	}
}

// Two administrators who remove each other at the same moment never leave the
// installation without one: the second request finds its session revoked.
// Both requests are parked behind the installation lock, each proven to wait
// there on a backend of its own, before it is released, so they really
// overlap.
func TestPostgresAdministratorsRemovingEachOtherKeepOne(t *testing.T) {
	store, bootstrap := openScratchStore(t)
	ctx := t.Context()
	viewer := []control.Role{control.RoleViewer}
	yes := true
	removals := map[string]func(store *Store, actor storetest.Actor, target string) error{
		"demote": func(store *Store, actor storetest.Actor, target string) error {
			_, err := storetest.EditUser(actor.In(ctx), store, target, control.UserPatch{Roles: &viewer})
			return err
		},
		"disable": func(store *Store, actor storetest.Actor, target string) error {
			_, err := storetest.EditUser(actor.In(ctx), store, target, control.UserPatch{Disabled: &yes})
			return err
		},
		"delete": func(store *Store, actor storetest.Actor, target string) error {
			return store.DeleteUser(actor.In(ctx), target)
		},
	}
	workerA, workerB := newWorker(t, store), newWorker(t, store)
	survivor := bootstrap
	for round := range 3 {
		for name, remove := range removals {
			other := newUser(t, store, survivor, []control.Role{control.RoleAdmin}, allApplications)
			a := survivor
			b := storetest.SignIn(t, store, other.Email, initialPassword)

			gate := holdInstallation(t, store)
			removingB := pending(func() error { return remove(workerA.Store, a, b.User.ID) })
			requireBlocked(t, store, "the first removal", gate, workerA, removingB)
			removingA := pending(func() error { return remove(workerB.Store, b, a.User.ID) })
			requireBlocked(t, store, "the second removal", gate, workerB, removingA)
			if err := gate.tx.Commit(); err != nil {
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

// Revoking sessions evicts them from the session cache.
func TestPostgresUserChangesEvictCachedSessions(t *testing.T) {
	store, admin := openScratchStore(t)
	cache := newMemorySessionCache()
	store.WithSessionCache(cache)
	t.Cleanup(func() { store.sessionCache = nil })
	ctx := context.Background()
	person := newUser(t, store, admin, []control.Role{control.RoleViewer}, allApplications)
	actor := storetest.SignIn(t, store, person.Email, initialPassword)
	hash := hashSecret(actor.SessionToken)
	if _, found, _ := cache.GetSessionUser(ctx, hash); !found {
		t.Fatal("expected the sign-in to cache the session")
	}
	name := "Renamed"
	if _, err := storetest.EditUser(admin.In(ctx), store, person.ID, control.UserPatch{Name: &name}); err != nil {
		t.Fatal(err)
	}
	if _, found, _ := cache.GetSessionUser(ctx, hash); !found {
		t.Fatal("a rename must keep the cached session")
	}
	if err := resetPassword(admin.In(ctx), store, person.ID, "another-password"); err != nil {
		t.Fatal(err)
	}
	if _, found, _ := cache.GetSessionUser(ctx, hash); found {
		t.Fatal("a reset must evict the cached session")
	}
}

// Deleting a user cascades to their sessions; each foreign key to users needs
// a usable index on its column to do that without scanning the table. The
// index must be valid and ready (a failed build leaves one that is neither),
// and a partial one must cover the lookup. Records that name a user who acted
// (recycled events) keep the identity they recorded and hold no foreign key.
func TestPostgresUserReferencesAreIndexed(t *testing.T) {
	store, _ := openScratchStore(t)
	for _, want := range []struct{ table, column, predicate string }{
		{"sessions", "user_id", ""},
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

// resetPassword sets the user's password as the caller of ctx.
func resetPassword(ctx context.Context, store control.Store, userID string, password string) error {
	user, _ := store.GetUser(ctx, userID)
	_, err := store.ResetUserPassword(ctx, userID, password, user.Revision)
	return err
}

// newUser creates an enabled user with the password "initial-password" and
// returns them.
func newUser(t *testing.T, store control.Store, admin storetest.Actor, roles []control.Role, access control.UserAccess) control.User {
	t.Helper()
	user, err := store.CreateUser(admin.In(t.Context()), control.NewUser{
		Email: control.NewID("person") + "@example.test", Name: "Person", Password: "initial-password", Roles: roles, Access: access,
	})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	return user
}

// initialPassword is the password newUser sets.
const initialPassword = "initial-password"

// clock is a store clock for tests that moves when told to. A still clock
// reads the same time until then; a ticking one also moves by a microsecond
// at every reading, the precision Postgres keeps, so what a test creates one
// after another is ordered by creation time.
type clock struct {
	mu   sync.Mutex
	now  time.Time
	tick time.Duration
}

// newClock is a still clock at at.
func newClock(at time.Time) *clock { return &clock{now: at} }

// newTickingClock is a ticking clock that starts at the current time.
func newTickingClock() *clock {
	return &clock{now: time.Now().UTC().Truncate(time.Microsecond), tick: time.Microsecond}
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(c.tick)
	return c.now
}

func (c *clock) Set(at time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = at
}

func (c *clock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func viewerRoles() []control.Role { return []control.Role{control.RoleViewer} }

// allApplications and selectedApplications build the two access modes.
var allApplications = control.UserAccess{Mode: control.AccessAll}

func selectedApplications(ids ...string) control.UserAccess {
	return control.UserAccess{Mode: control.AccessSelected, ApplicationIDs: ids}
}

// requireFields checks that err is a validation error naming exactly these
// members, as path:code pairs.
func requireFields(t *testing.T, what string, err error, want ...string) {
	t.Helper()
	var validation control.ValidationError
	if !errors.As(err, &validation) {
		t.Fatalf("%s: expected a validation error, got %v", what, err)
	}
	got := make([]string, 0, len(validation.Fields))
	for _, field := range validation.Fields {
		got = append(got, field.Path+":"+field.Code)
	}
	if !slices.Equal(got, want) {
		t.Fatalf("%s: expected fields %v, got %v", what, want, got)
	}
}

// requireRefusal checks that err is a 409 refusal at the given member.
func requireRefusal(t *testing.T, what string, err error, field string) {
	t.Helper()
	var conflict control.ConflictError
	if !errors.As(err, &conflict) || conflict.Field != field {
		t.Fatalf("%s: expected a conflict at %q, got %v", what, field, err)
	}
}

func requireNoSession(t *testing.T, store control.Store, what string, actor storetest.Actor) {
	t.Helper()
	if _, err := store.UserForToken(t.Context(), actor.SessionToken); !errors.Is(err, control.ErrUnauthorized) {
		t.Fatalf("%s: expected the session to be revoked, got %v", what, err)
	}
}

func requireSession(t *testing.T, store control.Store, what string, actor storetest.Actor) {
	t.Helper()
	if _, err := store.UserForToken(t.Context(), actor.SessionToken); err != nil {
		t.Fatalf("%s: expected the session to stay valid: %v", what, err)
	}
}

// signInsOf counts the sign-ins the user authored in the audit trail.
func signInsOf(t *testing.T, store control.Store, userID string) int {
	t.Helper()
	count := 0
	for _, entry := range auditEntries(t, store, "auth.login", "session") {
		if entry.Actor.ID == userID {
			count++
		}
	}
	return count
}

func listedUser(t *testing.T, store control.Store, id string) (control.User, bool) {
	t.Helper()
	users, err := store.ListUsers(t.Context(), control.UserQuery{})
	if err != nil {
		t.Fatalf("list users: %v", err)
	}
	for _, user := range users {
		if user.ID == id {
			return user, true
		}
	}
	return control.User{}, false
}

func auditEntries(t *testing.T, store control.Store, action string, resource string) []control.AuditLog {
	t.Helper()
	logs := storetest.AuditLogs(t, store, control.AuditFilter{})
	var matching []control.AuditLog
	for _, entry := range logs {
		if entry.Action == action && entry.Resource == resource {
			matching = append(matching, entry)
		}
	}
	return matching
}

// userEmailsAreUnique checks that an email is taken whatever its case.
func userEmailsAreUnique(t *testing.T, store control.Store, admin storetest.Actor) {
	t.Helper()
	user := newUser(t, store, admin, viewerRoles(), allApplications)
	_, err := store.CreateUser(admin.In(t.Context()), control.NewUser{
		Email: strings.ToUpper(user.Email), Name: "Twin", Password: initialPassword, Roles: viewerRoles(), Access: allApplications,
	})
	var conflict control.ConflictError
	if !errors.As(err, &conflict) || conflict != control.ErrUserEmailTaken {
		t.Fatalf("expected the email conflict, got %v", err)
	}
}

// userAccessIsItsOwnMode checks that the access mode is stored apart from the
// application list: selected with no applications stays selected, nothing
// widens it, unknown applications are a field error, and administrators
// always see everything.
func userAccessIsItsOwnMode(t *testing.T, store control.Store, admin storetest.Actor, applicationID string) {
	t.Helper()
	ctx := t.Context()
	none := newUser(t, store, admin, viewerRoles(), selectedApplications())
	if !isOnly(none.Applications) {
		t.Fatalf("selected with no applications must stay restricted to none, got %#v", none.Applications)
	}
	if read, _ := listedUser(t, store, none.ID); read.Applications.IsAll() {
		t.Fatal("listing widened a user restricted to none")
	}

	one, err := storetest.EditUser(admin.In(ctx), store, none.ID, control.UserPatch{Access: &control.UserAccess{Mode: control.AccessSelected, ApplicationIDs: []string{applicationID}}})
	if err != nil || !isOnly(one.Applications, applicationID) {
		t.Fatalf("grant one application: %#v, %v", one.Applications, err)
	}
	name := "Renamed"
	renamed, err := storetest.EditUser(admin.In(ctx), store, none.ID, control.UserPatch{Name: &name})
	if err != nil || !isOnly(renamed.Applications, applicationID) {
		t.Fatalf("a patch without access must keep it: %#v, %v", renamed.Applications, err)
	}
	cleared, err := storetest.EditUser(admin.In(ctx), store, none.ID, control.UserPatch{Access: &control.UserAccess{Mode: control.AccessSelected}})
	if err != nil || !isOnly(cleared.Applications) {
		t.Fatalf("an empty selection must mean none, not everything: %#v, %v", cleared.Applications, err)
	}
	everything, err := storetest.EditUser(admin.In(ctx), store, none.ID, control.UserPatch{Access: &allApplications})
	if err != nil || !everything.Applications.IsAll() {
		t.Fatalf("mode all must be unrestricted: %#v, %v", everything.Applications, err)
	}

	unknown := selectedApplications(applicationID, "app_does_not_exist")
	_, err = store.CreateUser(admin.In(ctx), control.NewUser{Email: control.NewID("p") + "@example.test", Name: "P", Password: initialPassword, Roles: viewerRoles(), Access: unknown})
	requireFields(t, "create with an unknown application", err, "/access/application_ids:not_found")
	_, err = storetest.EditUser(admin.In(ctx), store, none.ID, control.UserPatch{Access: &unknown})
	requireFields(t, "update with an unknown application", err, "/access/application_ids:not_found")
	_, err = storetest.EditUser(admin.In(ctx), store, none.ID, control.UserPatch{Access: &control.UserAccess{Mode: control.AccessSelected, ApplicationIDs: []string{"app\x00"}}})
	requireFields(t, "update with an application id no database stores", err, "/access/application_ids:not_found")

	administrator := newUser(t, store, admin, []control.Role{control.RoleAdmin}, selectedApplications())
	if !administrator.Applications.IsAll() {
		t.Fatalf("an administrator must always see every application, got %#v", administrator.Applications)
	}
	promoted := newUser(t, store, admin, viewerRoles(), selectedApplications(applicationID))
	roles := []control.Role{control.RoleAdmin}
	promoted, err = storetest.EditUser(admin.In(ctx), store, promoted.ID, control.UserPatch{Roles: &roles})
	if err != nil || !promoted.Applications.IsAll() {
		t.Fatalf("promoting a restricted user must set access to all: %#v, %v", promoted.Applications, err)
	}
	viewer := []control.Role{control.RoleViewer}
	demoted, err := storetest.EditUser(admin.In(ctx), store, promoted.ID, control.UserPatch{Roles: &viewer, Access: &control.UserAccess{Mode: control.AccessSelected}})
	if err != nil || !isOnly(demoted.Applications) {
		t.Fatalf("a demotion may restrict in the same patch: %#v, %v", demoted.Applications, err)
	}
}

// userInputIsValidated checks the field errors of create, update and list.
func userInputIsValidated(t *testing.T, store control.Store, admin storetest.Actor) {
	t.Helper()
	ctx := t.Context()
	create := func(user control.NewUser) error {
		_, err := store.CreateUser(admin.In(ctx), user)
		return err
	}
	valid := control.NewUser{Email: control.NewID("v") + "@example.test", Name: "V", Password: initialPassword, Roles: viewerRoles(), Access: allApplications}
	bad := valid
	bad.Email, bad.Name, bad.Password, bad.Roles = "no-at-sign", " ", "short", nil
	requireFields(t, "create", create(bad), "/email:invalid_format", "/name:required", "/password:too_short", "/roles:required")
	bad = valid
	bad.Roles = []control.Role{control.RoleViewer, control.RoleViewer, "root"}
	requireFields(t, "roles", create(bad), "/roles/1:invalid", "/roles/2:invalid_format")
	bad = valid
	bad.Access = control.UserAccess{Mode: "some"}
	requireFields(t, "access mode", create(bad), "/access/mode:invalid_format")
	bad.Access = control.UserAccess{Mode: control.AccessAll, ApplicationIDs: []string{"app_default"}}
	requireFields(t, "all with applications", create(bad), "/access/application_ids:invalid")
	bad = valid
	bad.Name = strings.Repeat("n", 121)
	requireFields(t, "long name", create(bad), "/name:too_long")
	bad = valid
	bad.Email = "a\x00b@example.test"
	requireFields(t, "email with NUL", create(bad), "/email:invalid_format")

	// 72 bytes is the most bcrypt takes; 8 characters, however many bytes, the least.
	bad = valid
	bad.Password = strings.Repeat("p", 73)
	requireFields(t, "73-byte password", create(bad), "/password:too_long")
	bad.Password = strings.Repeat("é", 37)
	requireFields(t, "74-byte password of 37 characters", create(bad), "/password:too_long")
	for _, ok := range []string{strings.Repeat("p", 72), strings.Repeat("é", 36), "日本語のパスワード"} {
		user := valid
		user.Email, user.Password = control.NewID("v")+"@example.test", ok
		if err := create(user); err != nil {
			t.Fatalf("password %q must be accepted: %v", ok, err)
		}
	}

	person := newUser(t, store, admin, viewerRoles(), allApplications)
	_, err := storetest.EditUser(admin.In(ctx), store, person.ID, control.UserPatch{})
	requireFields(t, "empty patch", err, ":required")
	empty := []control.Role{}
	blank := ""
	_, err = storetest.EditUser(admin.In(ctx), store, person.ID, control.UserPatch{Name: &blank, Roles: &empty})
	requireFields(t, "blank patch", err, "/name:required", "/roles:required")
	name := "Someone"
	if _, err := storetest.EditUser(admin.In(ctx), store, "usr_missing", control.UserPatch{Name: &name}); !errors.Is(err, control.ErrNotFound) {
		t.Fatalf("an unknown user must be not found, got %v", err)
	}

	_, err = store.ListUsers(ctx, control.UserQuery{Role: "root", Status: "gone", Search: "a\x00"})
	requireFields(t, "list filters", err, "/q:invalid_format", "/role:invalid_format", "/status:invalid_format")
	found, err := store.ListUsers(ctx, control.UserQuery{Search: "%"})
	if err != nil || len(found) != 0 {
		t.Fatalf("a percent sign is text, not a wildcard: %d users, %v", len(found), err)
	}
	found, err = store.ListUsers(ctx, control.UserQuery{Search: strings.ToUpper(person.Email[:12]), Role: "viewer", Status: "active"})
	if err != nil || !slices.ContainsFunc(found, func(u control.User) bool { return u.ID == person.ID }) {
		t.Fatalf("search, role and status must find the user: %v, %v", found, err)
	}
	found, err = store.ListUsers(ctx, control.UserQuery{Search: person.Email, Status: "disabled"})
	if err != nil || len(found) != 0 {
		t.Fatalf("an enabled user is not disabled: %v, %v", found, err)
	}
}

// userChangesNeedALiveSession checks that create, update, delete and reset
// re-validate the session they come with: an unknown session, or one a
// demotion revoked, is unauthorized and changes nothing. Whether the account
// may make the change at all is the request's rule, which the edge brings.
func userChangesNeedALiveSession(t *testing.T, store control.Store, admin storetest.Actor) {
	t.Helper()
	ctx := t.Context()
	target := newUser(t, store, admin, viewerRoles(), allApplications)
	name := "Changed"
	attempts := map[string]func(storetest.Actor) error{
		"create": func(a storetest.Actor) error {
			_, err := store.CreateUser(a.In(ctx), control.NewUser{Email: control.NewID("x") + "@example.test", Name: "X", Password: initialPassword, Roles: viewerRoles(), Access: allApplications})
			return err
		},
		"update": func(a storetest.Actor) error {
			_, err := storetest.EditUser(a.In(ctx), store, target.ID, control.UserPatch{Name: &name})
			return err
		},
		"delete": func(a storetest.Actor) error { return store.DeleteUser(a.In(ctx), target.ID) },
		"reset":  func(a storetest.Actor) error { return resetPassword(a.In(ctx), store, target.ID, "another-password") },
	}
	unknown := storetest.Actor{User: admin.User, SessionToken: "ses_unknown"}
	second := newUser(t, store, admin, []control.Role{control.RoleAdmin}, allApplications)
	demoted := storetest.SignIn(t, store, second.Email, initialPassword)
	roles := viewerRoles()
	if _, err := storetest.EditUser(admin.In(ctx), store, second.ID, control.UserPatch{Roles: &roles}); err != nil {
		t.Fatalf("demote: %v", err)
	}
	for what, attempt := range attempts {
		if err := attempt(unknown); !errors.Is(err, control.ErrUnauthorized) {
			t.Errorf("%s with an unknown session: expected unauthorized, got %v", what, err)
		}
		if err := attempt(demoted); !errors.Is(err, control.ErrUnauthorized) {
			t.Errorf("%s by a demoted administrator: expected unauthorized, got %v", what, err)
		}
	}
	if found, ok := listedUser(t, store, target.ID); !ok || found.Name != "Person" {
		t.Fatalf("a refused request changed the user: %#v", found)
	}
	if _, _, err := store.Login(ctx, target.Email, initialPassword); err != nil {
		t.Fatalf("a refused reset changed the password: %v", err)
	}
}

// userCallersProtectTheirOwnAccount checks the refusals of a caller acting on
// themselves.
func userCallersProtectTheirOwnAccount(t *testing.T, store control.Store, admin storetest.Actor) {
	t.Helper()
	ctx := t.Context()
	// A second administrator keeps these refusals about "self", not "last admin".
	newUser(t, store, admin, []control.Role{control.RoleAdmin}, allApplications)
	yes := true
	_, err := storetest.EditUser(admin.In(ctx), store, admin.User.ID, control.UserPatch{Disabled: &yes})
	requireRefusal(t, "disable self", err, "/disabled")
	roles := viewerRoles()
	_, err = storetest.EditUser(admin.In(ctx), store, admin.User.ID, control.UserPatch{Roles: &roles})
	requireRefusal(t, "demote self", err, "/roles")
	_, err = storetest.EditUser(admin.In(ctx), store, admin.User.ID, control.UserPatch{Access: &control.UserAccess{Mode: control.AccessSelected}})
	requireRefusal(t, "restrict self", err, "/access")
	requireRefusal(t, "delete self", store.DeleteUser(admin.In(ctx), admin.User.ID), "")
	requireRefusal(t, "reset self", resetPassword(admin.In(ctx), store, admin.User.ID, "another-password"), "")
	requireSession(t, store, "after refused changes", admin)

	name := "Admin Renamed"
	if updated, err := storetest.EditUser(admin.In(ctx), store, admin.User.ID, control.UserPatch{Name: &name}); err != nil || updated.Name != name {
		t.Fatalf("an administrator may rename themselves: %#v, %v", updated, err)
	}
	requireSession(t, store, "after a rename", admin)
}

// administratorsCannotRemoveEachOther is the sequential form of two
// administrators demoting, disabling or deleting each other: once one change
// lands, the other administrator's session is gone, so the second request is
// refused and one active administrator remains. (The concurrent form runs on
// Postgres.) It makes its own administrators, so the shared one stays.
func administratorsCannotRemoveEachOther(t *testing.T, store control.Store, admin storetest.Actor) {
	t.Helper()
	ctx := t.Context()
	older := newUser(t, store, admin, []control.Role{control.RoleAdmin}, allApplications)
	first := storetest.SignIn(t, store, older.Email, initialPassword)
	other := newUser(t, store, admin, []control.Role{control.RoleAdmin}, allApplications)
	second := storetest.SignIn(t, store, other.Email, initialPassword)
	viewer := viewerRoles()
	if _, err := storetest.EditUser(second.In(ctx), store, first.User.ID, control.UserPatch{Roles: &viewer}); err != nil {
		t.Fatalf("one administrator may demote another: %v", err)
	}
	if _, err := storetest.EditUser(first.In(ctx), store, other.ID, control.UserPatch{Roles: &viewer}); !errors.Is(err, control.ErrUnauthorized) {
		t.Fatalf("the demoted administrator's request must be refused, got %v", err)
	}
	yes := true
	if _, err := storetest.EditUser(first.In(ctx), store, other.ID, control.UserPatch{Disabled: &yes}); !errors.Is(err, control.ErrUnauthorized) {
		t.Fatalf("a disable by the demoted administrator must be refused, got %v", err)
	}
	if err := store.DeleteUser(first.In(ctx), other.ID); !errors.Is(err, control.ErrUnauthorized) {
		t.Fatalf("a delete by the demoted administrator must be refused, got %v", err)
	}
	if survivor, _ := listedUser(t, store, other.ID); !control.IsActiveAdmin(survivor) {
		t.Fatalf("the installation lost its administrator: %#v", survivor)
	}
}

// userDeletionKeepsTheirIdentityInAudit checks that deleting a user removes
// their sessions and login and leaves their email in the audit trail.
func userDeletionKeepsTheirIdentityInAudit(t *testing.T, store control.Store, admin storetest.Actor) {
	t.Helper()
	ctx := t.Context()
	person := newUser(t, store, admin, viewerRoles(), allApplications)
	actor := storetest.SignIn(t, store, person.Email, initialPassword)
	if got := signInsOf(t, store, person.ID); got != 1 {
		t.Fatalf("expected the user's own sign-in in the audit trail, found %d", got)
	}
	if err := store.DeleteUser(admin.In(ctx), person.ID); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if _, ok := listedUser(t, store, person.ID); ok {
		t.Fatal("the deleted user is still listed")
	}
	requireNoSession(t, store, "deleted user", actor)
	if _, _, err := store.Login(ctx, person.Email, initialPassword); !errors.Is(err, control.ErrInvalidCredentials) {
		t.Fatalf("the deleted user must not sign in, got %v", err)
	}
	if err := store.DeleteUser(admin.In(ctx), person.ID); !errors.Is(err, control.ErrNotFound) {
		t.Fatalf("deleting twice must be not found, got %v", err)
	}
	if got := signInsOf(t, store, person.ID); got != 1 {
		t.Fatalf("the audit entries the deleted user authored must stay, found %d sign-ins", got)
	}
	entries := auditEntries(t, store, "user.delete", person.ID)
	if len(entries) != 1 || entries[0].Actor.ID != admin.User.ID || entries[0].Details["email"] != person.Email {
		t.Fatalf("expected one delete entry carrying the email, got %#v", entries)
	}
	if created := auditEntries(t, store, "user.create", person.ID); len(created) != 1 || created[0].Details["email"] != person.Email {
		t.Fatalf("the user's other audit rows must stay: %#v", created)
	}
	// The email can be used again.
	again, err := store.CreateUser(admin.In(ctx), control.NewUser{Email: person.Email, Name: "Again", Password: initialPassword, Roles: viewerRoles(), Access: allApplications})
	if err != nil || again.ID == person.ID {
		t.Fatalf("the email of a deleted user must be free: %v", err)
	}
}

// userPasswordsChangeAndRevokeSessions checks the self change and the admin
// reset: a wrong current password is a field error that leaves the session
// alone, the change keeps this session and ends the others, a reset ends
// them all, and passwords are used exactly as typed.
func userPasswordsChangeAndRevokeSessions(t *testing.T, store control.Store, admin storetest.Actor) {
	t.Helper()
	ctx := t.Context()
	person := newUser(t, store, admin, viewerRoles(), allApplications)
	here := storetest.SignIn(t, store, person.Email, initialPassword)
	elsewhere := storetest.SignIn(t, store, person.Email, initialPassword)

	err := store.ChangeOwnPassword(here.In(ctx), "wrong-password", "brand-new-password")
	requireFields(t, "wrong current password", err, "/current_password:incorrect")
	if errors.Is(err, control.ErrUnauthorized) {
		t.Fatal("a wrong current password must not be a 401")
	}
	requireSession(t, store, "after a wrong current password", here)
	requireSession(t, store, "other session after a wrong current password", elsewhere)
	requireFields(t, "short new password", store.ChangeOwnPassword(here.In(ctx), initialPassword, "short"), "/new_password:too_short")
	requireFields(t, "long new password", store.ChangeOwnPassword(here.In(ctx), initialPassword, strings.Repeat("p", 73)), "/new_password:too_long")
	if err := store.ChangeOwnPassword(storetest.Actor{User: control.User{ID: person.ID}, SessionToken: "ses_unknown"}.In(ctx), initialPassword, "brand-new-password"); !errors.Is(err, control.ErrUnauthorized) {
		t.Fatalf("a session that is not live must be unauthorized, got %v", err)
	}

	spaced := "  spaced password  "
	if err := store.ChangeOwnPassword(here.In(ctx), initialPassword, spaced); err != nil {
		t.Fatalf("change password: %v", err)
	}
	requireSession(t, store, "the session that changed the password", here)
	requireNoSession(t, store, "another session", elsewhere)
	if _, _, err := store.Login(ctx, person.Email, initialPassword); !errors.Is(err, control.ErrInvalidCredentials) {
		t.Fatalf("the old password must stop working, got %v", err)
	}
	if _, _, err := store.Login(ctx, person.Email, strings.TrimSpace(spaced)); !errors.Is(err, control.ErrInvalidCredentials) {
		t.Fatalf("the password must not be trimmed, got %v", err)
	}
	signedIn := storetest.SignIn(t, store, person.Email, spaced)

	if err := resetPassword(admin.In(ctx), store, person.ID, "reset-by-admin"); err != nil {
		t.Fatalf("reset: %v", err)
	}
	requireNoSession(t, store, "after a reset", here)
	requireNoSession(t, store, "after a reset", signedIn)
	storetest.SignIn(t, store, person.Email, "reset-by-admin")
	requireFields(t, "short reset", resetPassword(admin.In(ctx), store, person.ID, "short"), "/password:too_short")
	requireFields(t, "long reset", resetPassword(admin.In(ctx), store, person.ID, strings.Repeat("p", 73)), "/password:too_long")
	if err := resetPassword(admin.In(ctx), store, "usr_missing", "reset-by-admin"); !errors.Is(err, control.ErrNotFound) {
		t.Fatalf("resetting an unknown user must be not found, got %v", err)
	}
	if got := auditEntries(t, store, "user.password_reset", person.ID); len(got) != 1 {
		t.Fatalf("expected one reset audit entry, got %d", len(got))
	}
	if got := auditEntries(t, store, "user.password_change", person.ID); len(got) != 1 {
		t.Fatalf("expected one change audit entry, got %d", len(got))
	}
}

// userDisablingEndsSessions checks that disabling and role changes end the
// user's sessions and that a disabled user can be enabled again.
func userDisablingEndsSessions(t *testing.T, store control.Store, admin storetest.Actor) {
	t.Helper()
	ctx := t.Context()
	person := newUser(t, store, admin, viewerRoles(), allApplications)
	actor := storetest.SignIn(t, store, person.Email, initialPassword)
	yes := true
	disabled, err := storetest.EditUser(admin.In(ctx), store, person.ID, control.UserPatch{Disabled: &yes})
	if err != nil || disabled.DisabledAt == nil {
		t.Fatalf("disable: %#v, %v", disabled, err)
	}
	requireNoSession(t, store, "disabled user", actor)
	again, err := storetest.EditUser(admin.In(ctx), store, person.ID, control.UserPatch{Disabled: &yes})
	if err != nil || !again.DisabledAt.Equal(*disabled.DisabledAt) {
		t.Fatalf("disabling again must keep the first time: %v vs %v (%v)", again.DisabledAt, disabled.DisabledAt, err)
	}
	no := false
	enabled, err := storetest.EditUser(admin.In(ctx), store, person.ID, control.UserPatch{Disabled: &no})
	if err != nil || enabled.DisabledAt != nil {
		t.Fatalf("enable: %#v, %v", enabled, err)
	}
	actor = storetest.SignIn(t, store, person.Email, initialPassword)
	roles := []control.Role{control.RoleSecurityEngineer, control.RoleViewer}
	if _, err := storetest.EditUser(admin.In(ctx), store, person.ID, control.UserPatch{Roles: &roles}); err != nil {
		t.Fatalf("change roles: %v", err)
	}
	requireNoSession(t, store, "after a role change", actor)
}

// userAdministratorsAreChecked checks that application ids are validated
// before the administrator override sets access to all: creating an
// administrator, promoting a user and editing an administrator refuse ids that
// name no application, and change nothing.
func userAdministratorsAreChecked(t *testing.T, store control.Store, admin storetest.Actor, applicationID string) {
	t.Helper()
	ctx := t.Context()
	missing := selectedApplications(applicationID, "app_does_not_exist")
	administrator := []control.Role{control.RoleAdmin}
	users := func() int {
		list, err := store.ListUsers(ctx, control.UserQuery{})
		if err != nil {
			t.Fatal(err)
		}
		return len(list)
	}

	before := users()
	_, err := store.CreateUser(admin.In(ctx), control.NewUser{Email: control.NewID("a") + "@example.test", Name: "A", Password: initialPassword, Roles: administrator, Access: missing})
	requireFields(t, "create an administrator", err, "/access/application_ids:not_found")
	if users() != before {
		t.Fatal("the refused creation stored a user")
	}
	listed, err := store.CreateUser(admin.In(ctx), control.NewUser{Email: control.NewID("a") + "@example.test", Name: "A", Password: initialPassword, Roles: administrator, Access: selectedApplications(applicationID)})
	if err != nil || !listed.Applications.IsAll() {
		t.Fatalf("an administrator naming a real application is created with access all: %#v, %v", listed.Applications, err)
	}

	viewer := newUser(t, store, admin, viewerRoles(), selectedApplications(applicationID))
	_, err = storetest.EditUser(admin.In(ctx), store, viewer.ID, control.UserPatch{Roles: &administrator, Access: &missing})
	requireFields(t, "promote", err, "/access/application_ids:not_found")
	if unchanged, _ := listedUser(t, store, viewer.ID); control.IsActiveAdmin(unchanged) || !isOnly(unchanged.Applications, applicationID) {
		t.Fatalf("the refused promotion changed the user: %#v", unchanged)
	}

	_, err = storetest.EditUser(admin.In(ctx), store, listed.ID, control.UserPatch{Access: &missing})
	requireFields(t, "edit an administrator", err, "/access/application_ids:not_found")
}

// userPasswordsAreComparedWhole checks that a password that only begins like
// the stored one is incorrect, at sign-in and as the current password: bcrypt
// reads at most 72 bytes, and the rest of a longer value must not be ignored.
func userPasswordsAreComparedWhole(t *testing.T, store control.Store, admin storetest.Actor) {
	t.Helper()
	ctx := t.Context()
	longest := strings.Repeat("p", control.MaxPasswordBytes)
	person, err := store.CreateUser(admin.In(ctx), control.NewUser{Email: control.NewID("p") + "@example.test", Name: "P", Password: longest, Roles: viewerRoles(), Access: allApplications})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.Login(ctx, person.Email, longest+"x"); !errors.Is(err, control.ErrInvalidCredentials) {
		t.Fatalf("a sign-in password with extra bytes: expected ErrInvalidCredentials, got %v", err)
	}
	actor := storetest.SignIn(t, store, person.Email, longest)
	err = store.ChangeOwnPassword(actor.In(ctx), longest+"x", "brand-new-password")
	requireFields(t, "a current password with extra bytes", err, "/current_password:incorrect")
	if _, _, err := store.Login(ctx, person.Email, "brand-new-password"); !errors.Is(err, control.ErrInvalidCredentials) {
		t.Fatalf("the refused change must leave the password alone, got %v", err)
	}
	if err := store.ChangeOwnPassword(actor.In(ctx), longest, "brand-new-password"); err != nil {
		t.Fatalf("the exact current password must work: %v", err)
	}
}

// TestPostgresLegacyShortCurrentPasswordStillWorks checks that an account whose
// password predates the length rules, here the one the actor is signed in
// with, can still present it.
func TestPostgresLegacyShortCurrentPasswordStillWorks(t *testing.T) {
	store, actor := openScratchStoreWith(t, time.Now, "short")
	current := "short"
	if len(current) >= control.MinPasswordLength {
		t.Fatalf("the legacy password %q is not short", current)
	}
	if err := store.ChangeOwnPassword(actor.In(t.Context()), current, "brand-new-password"); err != nil {
		t.Fatalf("a legacy short current password must work: %v", err)
	}
}

// userDeletionKeepsAuthoredRecords checks that records a deleted user
// authored stay as they were recorded: the system settings and protection
// settings keep their editor, and a recycled event its deleter.
func userDeletionKeepsAuthoredRecords(t *testing.T, store control.Store, admin storetest.Actor) {
	t.Helper()
	ctx := t.Context()
	app, err := store.CreateApplication(admin.In(ctx), control.Application{Name: "Authored " + control.NewID("app")})
	if err != nil {
		t.Fatal(err)
	}
	author := newUser(t, store, admin, []control.Role{control.RoleAdmin}, allApplications)
	minimum := "1.2.3"
	recorded := control.UserActor(author.ID, author.Email, author.Name)
	signedIn := storetest.SignIn(t, store, author.Email, initialPassword)
	system, err := store.UpdateSystemSettings(signedIn.In(ctx), control.SystemSettingsChange{ExpectedRevision: systemSettingsNow(t, store).Revision, AgentMinimumVersion: control.SettingChange{Set: &minimum}})
	if err != nil || system.UpdatedBy == nil || *system.UpdatedBy != recorded {
		t.Fatalf("the system settings must name their editor: %#v, %v", system.UpdatedBy, err)
	}
	scope := control.SettingsScope{ApplicationID: app.ID}
	current, err := store.ScopeSettings(ctx, scope)
	if err != nil {
		t.Fatal(err)
	}
	enabled := true
	saved, err := store.UpdateScopeSettings(signedIn.In(ctx), scope, control.SettingsPatch{ExpectedRevision: current.Revision, Allowlist: &control.AllowlistFields{Enabled: &enabled, Entries: &[]string{"/a/*"}}})
	if err != nil || saved.UpdatedBy == nil || *saved.UpdatedBy != recorded {
		t.Fatalf("the protection settings must name their editor: %#v, %v", saved.UpdatedBy, err)
	}
	event, err := store.IngestEvent(storetest.AsAgentOf(t, store, app), control.SecurityEvent{Type: "attack", ApplicationID: app.ID, Severity: "high", Message: "authored"})
	if err != nil {
		t.Fatal(err)
	}
	if changed, err := store.DeleteEvents(signedIn.In(ctx), []string{event.ID}); err != nil || len(changed) != 1 {
		t.Fatalf("recycle the event: %v, %v", changed, err)
	}
	deleter := control.UserActor(author.ID, author.Email, author.Name)

	if err := store.DeleteUser(admin.In(ctx), author.ID); err != nil {
		t.Fatal(err)
	}

	if kept, err := store.GetSystemSettings(ctx); err != nil || kept.UpdatedBy == nil || *kept.UpdatedBy != recorded {
		t.Fatalf("the system settings must keep the editor they recorded: %#v, %v", kept.UpdatedBy, err)
	}
	if kept, err := store.ScopeSettings(ctx, scope); err != nil || kept.UpdatedBy == nil || *kept.UpdatedBy != recorded {
		t.Fatalf("the protection settings must keep the editor they recorded: %#v, %v", kept.UpdatedBy, err)
	}
	recycled, err := store.GetEvent(admin.In(ctx), event.ID)
	if err != nil || recycled.DeletedAt == nil || recycled.DeletedBy == nil || *recycled.DeletedBy != deleter {
		t.Fatalf("the recycled event must stay deleted by %v as recorded: %#v, %v", deleter, recycled.DeletedBy, err)
	}
	if got := auditEntries(t, store, "user.create", author.ID); len(got) != 1 {
		t.Fatalf("audit identities must not be touched, found %#v", got)
	}
}

// userSearchMatchesNameOrEmail checks that the search term is looked for in
// the name and in the email separately: a term that only appears when the two
// are read together matches nothing.
func userSearchMatchesNameOrEmail(t *testing.T, store control.Store, admin storetest.Actor) {
	t.Helper()
	tag := strings.ToLower(control.NewID("s"))
	person, err := store.CreateUser(admin.In(t.Context()), control.NewUser{Email: tag + "@example.test", Name: "Bob " + tag, Password: initialPassword, Roles: viewerRoles(), Access: allApplications})
	if err != nil {
		t.Fatal(err)
	}
	for term, want := range map[string]bool{
		"BOB " + tag:                     true,  // the name
		tag + "@example":                 true,  // the email
		"example.test bob":               false, // the end of the email and the start of the name
		"test bob":                       false,
		tag + "@example.test bob " + tag: false,
	} {
		found, err := store.ListUsers(t.Context(), control.UserQuery{Search: term})
		if err != nil {
			t.Fatal(err)
		}
		if got := slices.ContainsFunc(found, func(u control.User) bool { return u.ID == person.ID }); got != want {
			t.Errorf("search %q: found=%v, want %v", term, got, want)
		}
	}
}

// TestPostgresSessionsExpireAtTheirExpiryTime checks the boundary: a session is
// live before its expiry time and gone at it, for reading and for every write
// that re-validates it. clock is the store's clock.
func TestPostgresSessionsExpireAtTheirExpiryTime(t *testing.T) {
	clock := newClock(time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC))
	store, admin := openScratchStoreWith(t, clock.Now, integrationAdminPassword)
	ctx := t.Context()
	person := newUser(t, store, admin, viewerRoles(), allApplications)
	second := newUser(t, store, admin, []control.Role{control.RoleAdmin}, allApplications)
	session, _, err := store.Login(ctx, second.Email, initialPassword)
	if err != nil {
		t.Fatal(err)
	}
	actor := storetest.Actor{User: control.User{ID: second.ID}, SessionToken: session.Token}
	own := storetest.SignIn(t, store, person.Email, initialPassword)
	name := "Renamed"

	clock.Set(session.ExpiresAt.Add(-time.Second))
	if _, err := store.UserForToken(ctx, session.Token); err != nil {
		t.Fatalf("a session just before its expiry time is live: %v", err)
	}
	if _, err := storetest.EditUser(actor.In(ctx), store, person.ID, control.UserPatch{Name: &name}); err != nil {
		t.Fatalf("a write just before the expiry time must work: %v", err)
	}

	clock.Set(session.ExpiresAt)
	if _, err := store.UserForToken(ctx, session.Token); !errors.Is(err, control.ErrUnauthorized) {
		t.Fatalf("a session at its expiry time is gone, got %v", err)
	}
	if _, err := storetest.EditUser(actor.In(ctx), store, person.ID, control.UserPatch{Name: &name}); !errors.Is(err, control.ErrUnauthorized) {
		t.Fatalf("a write at the expiry time must be refused, got %v", err)
	}
	if err := store.ChangeOwnPassword(own.In(ctx), initialPassword, "brand-new-password"); !errors.Is(err, control.ErrUnauthorized) {
		t.Fatalf("a password change at the expiry time must be refused, got %v", err)
	}
}

// TestPostgresRecordsTheLastSignIn checks, at exact times of the store's clock,
// that every successful sign-in is recorded and listed with the session
// expiring a TTL after it, that a user who never signed in has none, that a
// refused sign-in changes nothing, and that the recorded time never moves
// backwards: a sign-in made while the clock reads earlier than the recorded one
// (another replica running behind) keeps the later time. clock is the store's
// clock.
func TestPostgresRecordsTheLastSignIn(t *testing.T) {
	clock := newClock(time.Date(2026, 12, 19, 9, 0, 0, 0, time.UTC))
	store, admin := openScratchStoreWith(t, clock.Now, integrationAdminPassword)
	ctx := t.Context()
	person := newUser(t, store, admin, viewerRoles(), allApplications)
	if listed, _ := listedUser(t, store, person.ID); listed.LastLoginAt != nil {
		t.Fatalf("a user who never signed in has no last sign-in, got %v", listed.LastLoginAt)
	}

	requireSignIn := func(step string, at time.Time, recorded time.Time) {
		t.Helper()
		clock.Set(at)
		session, signedIn, err := store.Login(ctx, person.Email, initialPassword)
		if err != nil {
			t.Fatalf("%s: %v", step, err)
		}
		listed, _ := listedUser(t, store, person.ID)
		if listed.LastLoginAt == nil || !listed.LastLoginAt.Equal(recorded) {
			t.Fatalf("%s: the list must show %v, got %v", step, recorded, listed.LastLoginAt)
		}
		if signedIn.LastLoginAt == nil || !signedIn.LastLoginAt.Equal(recorded) {
			t.Fatalf("%s: the sign-in answer must carry %v, got %v", step, recorded, signedIn.LastLoginAt)
		}
		if want := recorded.Add(control.SessionTTL); !session.ExpiresAt.Equal(want) {
			t.Fatalf("%s: the session must expire at %v, got %v", step, want, session.ExpiresAt)
		}
	}

	first := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	requireSignIn("the first sign-in", first, first)

	clock.Set(first.Add(time.Hour))
	if _, _, err := store.Login(ctx, person.Email, "not-the-password"); !errors.Is(err, control.ErrInvalidCredentials) {
		t.Fatal(err)
	}
	if again, _ := listedUser(t, store, person.ID); again.LastLoginAt == nil || !again.LastLoginAt.Equal(first) {
		t.Fatalf("a refused sign-in must not be recorded: %v is not %v", again.LastLoginAt, first)
	}

	second := first.Add(2 * time.Hour)
	requireSignIn("a later sign-in", second, second)
	requireSignIn("a sign-in while the clock runs behind", first.Add(time.Hour), second)
}

// userResultsCannotChangeTheStore checks that nothing a store method returns
// aliases stored state: scribbling over every mutable field of each returned
// user, from every method that returns one, leaves the account as it was.
func userResultsCannotChangeTheStore(t *testing.T, store control.Store, admin storetest.Actor) {
	t.Helper()
	ctx := t.Context()
	person := newUser(t, store, admin, viewerRoles(), allApplications)
	if _, _, err := store.Login(ctx, person.Email, initialPassword); err != nil {
		t.Fatal(err)
	}
	away := newUser(t, store, admin, viewerRoles(), allApplications)
	yes := true
	if _, err := storetest.EditUser(admin.In(ctx), store, away.ID, control.UserPatch{Disabled: &yes}); err != nil {
		t.Fatal(err)
	}
	signedIn, _ := listedUser(t, store, person.ID)
	disabled, _ := listedUser(t, store, away.ID)
	if signedIn.LastLoginAt == nil || disabled.DisabledAt == nil || len(signedIn.Roles) == 0 {
		t.Fatalf("the accounts must carry what the test scribbles over: %#v, %#v", signedIn, disabled)
	}

	scribble := func(user *control.User) {
		if user.LastLoginAt != nil {
			*user.LastLoginAt = time.Unix(1, 0)
		}
		if user.DisabledAt != nil {
			*user.DisabledAt = time.Unix(2, 0)
		}
		for i := range user.Roles {
			user.Roles[i] = control.RoleAdmin
		}
	}
	// requireUntouched reads both accounts, lets the caller scribble over a
	// result, and reads them again. What it reads is rendered to text at once:
	// a copy that still aliased the store would change along with it.
	requireUntouched := func(source string, scribbleOver func()) {
		t.Helper()
		render := func(id string) string {
			user, _ := listedUser(t, store, id)
			return fmt.Sprintf("roles %v, signed in %s, disabled %s", user.Roles, formatTime(user.LastLoginAt), formatTime(user.DisabledAt))
		}
		before := map[string]string{person.ID: render(person.ID), away.ID: render(away.ID)}
		scribbleOver()
		for id, want := range before {
			if got := render(id); got != want {
				t.Fatalf("after changing what %s returned, %s reads %q, want %q", source, id, got, want)
			}
		}
	}

	_, loggedIn, err := store.Login(ctx, person.Email, initialPassword)
	if err != nil {
		t.Fatal(err)
	}
	requireUntouched("Login", func() { scribble(&loggedIn) })

	listed, err := store.ListUsers(ctx, control.UserQuery{})
	if err != nil {
		t.Fatal(err)
	}
	requireUntouched("ListUsers", func() {
		for i := range listed {
			scribble(&listed[i])
		}
	})

	session, _, err := store.Login(ctx, person.Email, initialPassword)
	if err != nil {
		t.Fatal(err)
	}
	read, err := store.UserForToken(ctx, session.Token)
	if err != nil {
		t.Fatal(err)
	}
	requireUntouched("UserForToken", func() { scribble(&read) })

	name := "Renamed"
	updated, err := storetest.EditUser(admin.In(ctx), store, away.ID, control.UserPatch{Name: &name})
	if err != nil {
		t.Fatal(err)
	}
	requireUntouched("UpdateUser", func() { scribble(&updated) })

	created := newUser(t, store, admin, viewerRoles(), allApplications)
	requireUntouched("CreateUser", func() { scribble(&created) })
	if again, _ := listedUser(t, store, created.ID); !slices.Equal(again.Roles, viewerRoles()) {
		t.Fatalf("after changing what CreateUser returned, the account reads %#v", again)
	}
}

func formatTime(at *time.Time) string {
	if at == nil {
		return "never"
	}
	return at.UTC().Format(time.RFC3339Nano)
}

// isOnly reports whether scope is exactly the named applications.
func isOnly(scope tenancy.Scope, ids ...string) bool {
	return !scope.IsAll() && slices.Equal(scope.IDs(), ids)
}
