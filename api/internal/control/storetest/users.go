package storetest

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
	"github.com/ohmyrasp/control-plane/internal/tenancy"
)

// Actor is a signed-in user as a request of theirs reaches the store: the
// session they presented and the account behind it.
type Actor struct {
	User         control.User
	SessionToken string
}

// In is ctx as the edge hands it to the store for a request of the actor's:
// it carries their authorization, which admits every signed-in user, and
// their scope.
func (a Actor) In(ctx context.Context) context.Context {
	ctx = control.WithAuthorization(ctx, control.Authorization{SessionToken: a.SessionToken, User: a.User})
	return tenancy.WithScope(ctx, a.User.EntitlementScope())
}

// SignIn signs the user in and returns them as the actor of their requests.
func SignIn(t *testing.T, store control.Store, email string, password string) Actor {
	t.Helper()
	session, _, err := store.Login(t.Context(), email, password)
	if err != nil {
		t.Fatalf("sign in %s: %v", email, err)
	}
	user, err := store.UserForToken(t.Context(), session.Token)
	if err != nil {
		t.Fatalf("read the session of %s: %v", email, err)
	}
	return Actor{User: user, SessionToken: session.Token}
}

// AsAgent is ctx as the edge hands it to the store for a request of an agent
// that authenticated with credential (what store.AuthorizeAgent returned).
func AsAgent(ctx context.Context, credential control.AgentCredential) context.Context {
	return control.WithAgentCredential(ctx, credential)
}

// NewUser creates an enabled user with the password "initial-password" and
// returns them.
func NewUser(t *testing.T, store control.Store, admin Actor, roles []control.Role, access control.UserAccess) control.User {
	t.Helper()
	user, err := store.CreateUser(admin.In(t.Context()), control.NewUser{
		Email: control.NewID("person") + "@example.test", Name: "Person", Password: "initial-password", Roles: roles, Access: access,
	})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	return user
}

// InitialPassword is the password NewUser sets.
const InitialPassword = "initial-password"

// Clock is a store clock for tests that moves when told to. A still clock
// reads the same time until then; a ticking one also moves by a microsecond
// at every reading, the precision Postgres keeps, so what a test creates one
// after another is ordered by creation time.
type Clock struct {
	mu   sync.Mutex
	now  time.Time
	tick time.Duration
}

// NewClock is a still clock at at.
func NewClock(at time.Time) *Clock { return &Clock{now: at} }

// NewTickingClock is a ticking clock that starts at the current time.
func NewTickingClock() *Clock {
	return &Clock{now: time.Now().UTC().Truncate(time.Microsecond), tick: time.Microsecond}
}

func (c *Clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(c.tick)
	return c.now
}

func (c *Clock) Set(at time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = at
}

func (c *Clock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func viewerRoles() []control.Role { return []control.Role{control.RoleViewer} }

// AllApplications and SelectedApplications build the two access modes.
var AllApplications = control.UserAccess{Mode: control.AccessAll}

func SelectedApplications(ids ...string) control.UserAccess {
	return control.UserAccess{Mode: control.AccessSelected, ApplicationIDs: ids}
}

// RequireFields checks that err is a validation error naming exactly these
// members, as path:code pairs.
func RequireFields(t *testing.T, what string, err error, want ...string) {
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

// RequireRefusal checks that err is a 409 refusal at the given member.
func RequireRefusal(t *testing.T, what string, err error, field string) {
	t.Helper()
	var conflict control.ConflictError
	if !errors.As(err, &conflict) || conflict.Field != field {
		t.Fatalf("%s: expected a conflict at %q, got %v", what, field, err)
	}
}

func requireNoSession(t *testing.T, store control.Store, what string, actor Actor) {
	t.Helper()
	if _, err := store.UserForToken(t.Context(), actor.SessionToken); !errors.Is(err, control.ErrUnauthorized) {
		t.Fatalf("%s: expected the session to be revoked, got %v", what, err)
	}
}

func requireSession(t *testing.T, store control.Store, what string, actor Actor) {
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

func userByID(t *testing.T, store control.Store, id string) (control.User, bool) {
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
	logs := AuditLogs(t, store, control.AuditFilter{})
	var matching []control.AuditLog
	for _, entry := range logs {
		if entry.Action == action && entry.Resource == resource {
			matching = append(matching, entry)
		}
	}
	return matching
}

// UserEmailsAreUnique checks that an email is taken whatever its case.
func UserEmailsAreUnique(t *testing.T, store control.Store, admin Actor) {
	t.Helper()
	user := NewUser(t, store, admin, viewerRoles(), AllApplications)
	_, err := store.CreateUser(admin.In(t.Context()), control.NewUser{
		Email: strings.ToUpper(user.Email), Name: "Twin", Password: InitialPassword, Roles: viewerRoles(), Access: AllApplications,
	})
	var conflict control.ConflictError
	if !errors.As(err, &conflict) || conflict != control.ErrUserEmailTaken {
		t.Fatalf("expected the email conflict, got %v", err)
	}
}

// UserAccessIsItsOwnMode checks that the access mode is stored apart from the
// application list: selected with no applications stays selected, nothing
// widens it, unknown applications are a field error, and administrators
// always see everything.
func UserAccessIsItsOwnMode(t *testing.T, store control.Store, admin Actor, applicationID string) {
	t.Helper()
	ctx := t.Context()
	none := NewUser(t, store, admin, viewerRoles(), SelectedApplications())
	if !isOnly(none.Applications) {
		t.Fatalf("selected with no applications must stay restricted to none, got %#v", none.Applications)
	}
	if read, _ := userByID(t, store, none.ID); read.Applications.IsAll() {
		t.Fatal("listing widened a user restricted to none")
	}

	one, err := store.UpdateUser(admin.In(ctx), none.ID, control.UserPatch{Access: &control.UserAccess{Mode: control.AccessSelected, ApplicationIDs: []string{applicationID}}})
	if err != nil || !isOnly(one.Applications, applicationID) {
		t.Fatalf("grant one application: %#v, %v", one.Applications, err)
	}
	name := "Renamed"
	renamed, err := store.UpdateUser(admin.In(ctx), none.ID, control.UserPatch{Name: &name})
	if err != nil || !isOnly(renamed.Applications, applicationID) {
		t.Fatalf("a patch without access must keep it: %#v, %v", renamed.Applications, err)
	}
	cleared, err := store.UpdateUser(admin.In(ctx), none.ID, control.UserPatch{Access: &control.UserAccess{Mode: control.AccessSelected}})
	if err != nil || !isOnly(cleared.Applications) {
		t.Fatalf("an empty selection must mean none, not everything: %#v, %v", cleared.Applications, err)
	}
	everything, err := store.UpdateUser(admin.In(ctx), none.ID, control.UserPatch{Access: &AllApplications})
	if err != nil || !everything.Applications.IsAll() {
		t.Fatalf("mode all must be unrestricted: %#v, %v", everything.Applications, err)
	}

	unknown := SelectedApplications(applicationID, "app_does_not_exist")
	_, err = store.CreateUser(admin.In(ctx), control.NewUser{Email: control.NewID("p") + "@example.test", Name: "P", Password: InitialPassword, Roles: viewerRoles(), Access: unknown})
	RequireFields(t, "create with an unknown application", err, "/access/application_ids:not_found")
	_, err = store.UpdateUser(admin.In(ctx), none.ID, control.UserPatch{Access: &unknown})
	RequireFields(t, "update with an unknown application", err, "/access/application_ids:not_found")
	_, err = store.UpdateUser(admin.In(ctx), none.ID, control.UserPatch{Access: &control.UserAccess{Mode: control.AccessSelected, ApplicationIDs: []string{"app\x00"}}})
	RequireFields(t, "update with an application id no database stores", err, "/access/application_ids:not_found")

	administrator := NewUser(t, store, admin, []control.Role{control.RoleAdmin}, SelectedApplications())
	if !administrator.Applications.IsAll() {
		t.Fatalf("an administrator must always see every application, got %#v", administrator.Applications)
	}
	promoted := NewUser(t, store, admin, viewerRoles(), SelectedApplications(applicationID))
	roles := []control.Role{control.RoleAdmin}
	promoted, err = store.UpdateUser(admin.In(ctx), promoted.ID, control.UserPatch{Roles: &roles})
	if err != nil || !promoted.Applications.IsAll() {
		t.Fatalf("promoting a restricted user must set access to all: %#v, %v", promoted.Applications, err)
	}
	viewer := []control.Role{control.RoleViewer}
	demoted, err := store.UpdateUser(admin.In(ctx), promoted.ID, control.UserPatch{Roles: &viewer, Access: &control.UserAccess{Mode: control.AccessSelected}})
	if err != nil || !isOnly(demoted.Applications) {
		t.Fatalf("a demotion may restrict in the same patch: %#v, %v", demoted.Applications, err)
	}
}

// UserInputIsValidated checks the field errors of create, update and list.
func UserInputIsValidated(t *testing.T, store control.Store, admin Actor) {
	t.Helper()
	ctx := t.Context()
	create := func(user control.NewUser) error {
		_, err := store.CreateUser(admin.In(ctx), user)
		return err
	}
	valid := control.NewUser{Email: control.NewID("v") + "@example.test", Name: "V", Password: InitialPassword, Roles: viewerRoles(), Access: AllApplications}
	bad := valid
	bad.Email, bad.Name, bad.Password, bad.Roles = "no-at-sign", " ", "short", nil
	RequireFields(t, "create", create(bad), "/email:invalid_format", "/name:required", "/password:too_short", "/roles:required")
	bad = valid
	bad.Roles = []control.Role{control.RoleViewer, control.RoleViewer, "root"}
	RequireFields(t, "roles", create(bad), "/roles/1:invalid", "/roles/2:invalid_format")
	bad = valid
	bad.Access = control.UserAccess{Mode: "some"}
	RequireFields(t, "access mode", create(bad), "/access/mode:invalid_format")
	bad.Access = control.UserAccess{Mode: control.AccessAll, ApplicationIDs: []string{"app_default"}}
	RequireFields(t, "all with applications", create(bad), "/access/application_ids:invalid")
	bad = valid
	bad.Name = strings.Repeat("n", 121)
	RequireFields(t, "long name", create(bad), "/name:too_long")
	bad = valid
	bad.Email = "a\x00b@example.test"
	RequireFields(t, "email with NUL", create(bad), "/email:invalid_format")

	// 72 bytes is the most bcrypt takes; 8 characters, however many bytes, the least.
	bad = valid
	bad.Password = strings.Repeat("p", 73)
	RequireFields(t, "73-byte password", create(bad), "/password:too_long")
	bad.Password = strings.Repeat("é", 37)
	RequireFields(t, "74-byte password of 37 characters", create(bad), "/password:too_long")
	for _, ok := range []string{strings.Repeat("p", 72), strings.Repeat("é", 36), "日本語のパスワード"} {
		user := valid
		user.Email, user.Password = control.NewID("v")+"@example.test", ok
		if err := create(user); err != nil {
			t.Fatalf("password %q must be accepted: %v", ok, err)
		}
	}

	person := NewUser(t, store, admin, viewerRoles(), AllApplications)
	_, err := store.UpdateUser(admin.In(ctx), person.ID, control.UserPatch{})
	RequireFields(t, "empty patch", err, ":required")
	empty := []control.Role{}
	blank := ""
	_, err = store.UpdateUser(admin.In(ctx), person.ID, control.UserPatch{Name: &blank, Roles: &empty})
	RequireFields(t, "blank patch", err, "/name:required", "/roles:required")
	name := "Someone"
	if _, err := store.UpdateUser(admin.In(ctx), "usr_missing", control.UserPatch{Name: &name}); !errors.Is(err, control.ErrNotFound) {
		t.Fatalf("an unknown user must be not found, got %v", err)
	}

	_, err = store.ListUsers(ctx, control.UserQuery{Role: "root", Status: "gone", Search: "a\x00"})
	RequireFields(t, "list filters", err, "/q:invalid_format", "/role:invalid_format", "/status:invalid_format")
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

// UserPrivilegeChangesNeedAnAdministrator checks that create, update, delete
// and reset re-validate who asks: a revoked or expired session is
// unauthorized, a session of a non-administrator is forbidden.
func UserPrivilegeChangesNeedAnAdministrator(t *testing.T, store control.Store, admin Actor) {
	t.Helper()
	ctx := t.Context()
	person := NewUser(t, store, admin, viewerRoles(), AllApplications)
	viewer := SignIn(t, store, person.Email, InitialPassword)
	target := NewUser(t, store, admin, viewerRoles(), AllApplications)
	name := "Changed"
	attempts := map[string]func(Actor) error{
		"create": func(a Actor) error {
			_, err := store.CreateUser(a.In(ctx), control.NewUser{Email: control.NewID("x") + "@example.test", Name: "X", Password: InitialPassword, Roles: viewerRoles(), Access: AllApplications})
			return err
		},
		"update": func(a Actor) error {
			_, err := store.UpdateUser(a.In(ctx), target.ID, control.UserPatch{Name: &name})
			return err
		},
		"delete": func(a Actor) error { return store.DeleteUser(a.In(ctx), target.ID) },
		"reset":  func(a Actor) error { return store.ResetUserPassword(a.In(ctx), target.ID, "another-password") },
	}
	for what, attempt := range attempts {
		if err := attempt(viewer); !errors.Is(err, control.ErrForbidden) {
			t.Errorf("%s by a viewer: expected forbidden, got %v", what, err)
		}
		if err := attempt(Actor{User: control.User{ID: admin.User.ID}, SessionToken: "ses_unknown"}); !errors.Is(err, control.ErrUnauthorized) {
			t.Errorf("%s with an unknown session: expected unauthorized, got %v", what, err)
		}
		if err := attempt(Actor{User: control.User{ID: person.ID}, SessionToken: admin.SessionToken}); !errors.Is(err, control.ErrUnauthorized) {
			t.Errorf("%s with another user's session: expected unauthorized, got %v", what, err)
		}
	}
	// An administrator whose session was revoked by a demotion stops at once.
	second := NewUser(t, store, admin, []control.Role{control.RoleAdmin}, AllApplications)
	secondActor := SignIn(t, store, second.Email, InitialPassword)
	roles := viewerRoles()
	if _, err := store.UpdateUser(admin.In(ctx), second.ID, control.UserPatch{Roles: &roles}); err != nil {
		t.Fatalf("demote: %v", err)
	}
	for what, attempt := range attempts {
		if err := attempt(secondActor); !errors.Is(err, control.ErrUnauthorized) {
			t.Errorf("%s by a demoted administrator: expected unauthorized, got %v", what, err)
		}
	}
	if found, _ := userByID(t, store, target.ID); found.Name != "Person" {
		t.Fatalf("a refused request changed the user: %#v", found)
	}
}

// UserCallersProtectTheirOwnAccount checks the refusals of a caller acting on
// themselves.
func UserCallersProtectTheirOwnAccount(t *testing.T, store control.Store, admin Actor) {
	t.Helper()
	ctx := t.Context()
	// A second administrator keeps these refusals about "self", not "last admin".
	NewUser(t, store, admin, []control.Role{control.RoleAdmin}, AllApplications)
	yes := true
	_, err := store.UpdateUser(admin.In(ctx), admin.User.ID, control.UserPatch{Disabled: &yes})
	RequireRefusal(t, "disable self", err, "/disabled")
	roles := viewerRoles()
	_, err = store.UpdateUser(admin.In(ctx), admin.User.ID, control.UserPatch{Roles: &roles})
	RequireRefusal(t, "demote self", err, "/roles")
	_, err = store.UpdateUser(admin.In(ctx), admin.User.ID, control.UserPatch{Access: &control.UserAccess{Mode: control.AccessSelected}})
	RequireRefusal(t, "restrict self", err, "/access")
	RequireRefusal(t, "delete self", store.DeleteUser(admin.In(ctx), admin.User.ID), "")
	RequireRefusal(t, "reset self", store.ResetUserPassword(admin.In(ctx), admin.User.ID, "another-password"), "")
	requireSession(t, store, "after refused changes", admin)

	name := "Admin Renamed"
	if updated, err := store.UpdateUser(admin.In(ctx), admin.User.ID, control.UserPatch{Name: &name}); err != nil || updated.Name != name {
		t.Fatalf("an administrator may rename themselves: %#v, %v", updated, err)
	}
	requireSession(t, store, "after a rename", admin)
}

// AdministratorsCannotRemoveEachOther is the sequential form of two
// administrators demoting, disabling or deleting each other: once one change
// lands, the other administrator's session is gone, so the second request is
// refused and one active administrator remains. (The concurrent form runs on
// Postgres.) It makes its own administrators, so the shared one stays.
func AdministratorsCannotRemoveEachOther(t *testing.T, store control.Store, admin Actor) {
	t.Helper()
	ctx := t.Context()
	older := NewUser(t, store, admin, []control.Role{control.RoleAdmin}, AllApplications)
	first := SignIn(t, store, older.Email, InitialPassword)
	other := NewUser(t, store, admin, []control.Role{control.RoleAdmin}, AllApplications)
	second := SignIn(t, store, other.Email, InitialPassword)
	viewer := viewerRoles()
	if _, err := store.UpdateUser(second.In(ctx), first.User.ID, control.UserPatch{Roles: &viewer}); err != nil {
		t.Fatalf("one administrator may demote another: %v", err)
	}
	if _, err := store.UpdateUser(first.In(ctx), other.ID, control.UserPatch{Roles: &viewer}); !errors.Is(err, control.ErrUnauthorized) {
		t.Fatalf("the demoted administrator's request must be refused, got %v", err)
	}
	yes := true
	if _, err := store.UpdateUser(first.In(ctx), other.ID, control.UserPatch{Disabled: &yes}); !errors.Is(err, control.ErrUnauthorized) {
		t.Fatalf("a disable by the demoted administrator must be refused, got %v", err)
	}
	if err := store.DeleteUser(first.In(ctx), other.ID); !errors.Is(err, control.ErrUnauthorized) {
		t.Fatalf("a delete by the demoted administrator must be refused, got %v", err)
	}
	if survivor, _ := userByID(t, store, other.ID); !control.IsActiveAdmin(survivor) {
		t.Fatalf("the organization lost its administrator: %#v", survivor)
	}
}

// UserDeletionKeepsTheirIdentityInAudit checks that deleting a user removes
// their sessions and login and leaves their email in the audit trail.
func UserDeletionKeepsTheirIdentityInAudit(t *testing.T, store control.Store, admin Actor) {
	t.Helper()
	ctx := t.Context()
	person := NewUser(t, store, admin, viewerRoles(), AllApplications)
	actor := SignIn(t, store, person.Email, InitialPassword)
	if got := signInsOf(t, store, person.ID); got != 1 {
		t.Fatalf("expected the user's own sign-in in the audit trail, found %d", got)
	}
	if err := store.DeleteUser(admin.In(ctx), person.ID); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if _, ok := userByID(t, store, person.ID); ok {
		t.Fatal("the deleted user is still listed")
	}
	requireNoSession(t, store, "deleted user", actor)
	if _, _, err := store.Login(ctx, person.Email, InitialPassword); !errors.Is(err, control.ErrInvalidCredentials) {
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
	again, err := store.CreateUser(admin.In(ctx), control.NewUser{Email: person.Email, Name: "Again", Password: InitialPassword, Roles: viewerRoles(), Access: AllApplications})
	if err != nil || again.ID == person.ID {
		t.Fatalf("the email of a deleted user must be free: %v", err)
	}
}

// UserPasswordsChangeAndRevokeSessions checks the self change and the admin
// reset: a wrong current password is a field error that leaves the session
// alone, the change keeps this session and ends the others, a reset ends
// them all, and passwords are used exactly as typed.
func UserPasswordsChangeAndRevokeSessions(t *testing.T, store control.Store, admin Actor) {
	t.Helper()
	ctx := t.Context()
	person := NewUser(t, store, admin, viewerRoles(), AllApplications)
	here := SignIn(t, store, person.Email, InitialPassword)
	elsewhere := SignIn(t, store, person.Email, InitialPassword)

	err := store.ChangeOwnPassword(here.In(ctx), "wrong-password", "brand-new-password")
	RequireFields(t, "wrong current password", err, "/current_password:incorrect")
	if errors.Is(err, control.ErrUnauthorized) {
		t.Fatal("a wrong current password must not be a 401")
	}
	requireSession(t, store, "after a wrong current password", here)
	requireSession(t, store, "other session after a wrong current password", elsewhere)
	RequireFields(t, "short new password", store.ChangeOwnPassword(here.In(ctx), InitialPassword, "short"), "/new_password:too_short")
	RequireFields(t, "long new password", store.ChangeOwnPassword(here.In(ctx), InitialPassword, strings.Repeat("p", 73)), "/new_password:too_long")
	if err := store.ChangeOwnPassword(Actor{User: control.User{ID: person.ID}, SessionToken: "ses_unknown"}.In(ctx), InitialPassword, "brand-new-password"); !errors.Is(err, control.ErrUnauthorized) {
		t.Fatalf("a session that is not live must be unauthorized, got %v", err)
	}

	spaced := "  spaced password  "
	if err := store.ChangeOwnPassword(here.In(ctx), InitialPassword, spaced); err != nil {
		t.Fatalf("change password: %v", err)
	}
	requireSession(t, store, "the session that changed the password", here)
	requireNoSession(t, store, "another session", elsewhere)
	if _, _, err := store.Login(ctx, person.Email, InitialPassword); !errors.Is(err, control.ErrInvalidCredentials) {
		t.Fatalf("the old password must stop working, got %v", err)
	}
	if _, _, err := store.Login(ctx, person.Email, strings.TrimSpace(spaced)); !errors.Is(err, control.ErrInvalidCredentials) {
		t.Fatalf("the password must not be trimmed, got %v", err)
	}
	signedIn := SignIn(t, store, person.Email, spaced)

	if err := store.ResetUserPassword(admin.In(ctx), person.ID, "reset-by-admin"); err != nil {
		t.Fatalf("reset: %v", err)
	}
	requireNoSession(t, store, "after a reset", here)
	requireNoSession(t, store, "after a reset", signedIn)
	SignIn(t, store, person.Email, "reset-by-admin")
	RequireFields(t, "short reset", store.ResetUserPassword(admin.In(ctx), person.ID, "short"), "/password:too_short")
	RequireFields(t, "long reset", store.ResetUserPassword(admin.In(ctx), person.ID, strings.Repeat("p", 73)), "/password:too_long")
	if err := store.ResetUserPassword(admin.In(ctx), "usr_missing", "reset-by-admin"); !errors.Is(err, control.ErrNotFound) {
		t.Fatalf("resetting an unknown user must be not found, got %v", err)
	}
	if got := auditEntries(t, store, "user.password_reset", person.ID); len(got) != 1 {
		t.Fatalf("expected one reset audit entry, got %d", len(got))
	}
	if got := auditEntries(t, store, "user.password_change", person.ID); len(got) != 1 {
		t.Fatalf("expected one change audit entry, got %d", len(got))
	}
}

// UserDisablingEndsSessions checks that disabling and role changes end the
// user's sessions and that a disabled user can be enabled again.
func UserDisablingEndsSessions(t *testing.T, store control.Store, admin Actor) {
	t.Helper()
	ctx := t.Context()
	person := NewUser(t, store, admin, viewerRoles(), AllApplications)
	actor := SignIn(t, store, person.Email, InitialPassword)
	yes := true
	disabled, err := store.UpdateUser(admin.In(ctx), person.ID, control.UserPatch{Disabled: &yes})
	if err != nil || disabled.DisabledAt == nil {
		t.Fatalf("disable: %#v, %v", disabled, err)
	}
	requireNoSession(t, store, "disabled user", actor)
	again, err := store.UpdateUser(admin.In(ctx), person.ID, control.UserPatch{Disabled: &yes})
	if err != nil || !again.DisabledAt.Equal(*disabled.DisabledAt) {
		t.Fatalf("disabling again must keep the first time: %v vs %v (%v)", again.DisabledAt, disabled.DisabledAt, err)
	}
	no := false
	enabled, err := store.UpdateUser(admin.In(ctx), person.ID, control.UserPatch{Disabled: &no})
	if err != nil || enabled.DisabledAt != nil {
		t.Fatalf("enable: %#v, %v", enabled, err)
	}
	actor = SignIn(t, store, person.Email, InitialPassword)
	roles := []control.Role{control.RoleSecurityEngineer, control.RoleViewer}
	if _, err := store.UpdateUser(admin.In(ctx), person.ID, control.UserPatch{Roles: &roles}); err != nil {
		t.Fatalf("change roles: %v", err)
	}
	requireNoSession(t, store, "after a role change", actor)
}

// UserAdministratorsAreChecked checks that application ids are validated
// before the administrator override sets access to all: creating an
// administrator, promoting a user and editing an administrator refuse ids that
// name no application, and change nothing.
func UserAdministratorsAreChecked(t *testing.T, store control.Store, admin Actor, applicationID string) {
	t.Helper()
	ctx := t.Context()
	missing := SelectedApplications(applicationID, "app_does_not_exist")
	administrator := []control.Role{control.RoleAdmin}
	users := func() int {
		list, err := store.ListUsers(ctx, control.UserQuery{})
		if err != nil {
			t.Fatal(err)
		}
		return len(list)
	}

	before := users()
	_, err := store.CreateUser(admin.In(ctx), control.NewUser{Email: control.NewID("a") + "@example.test", Name: "A", Password: InitialPassword, Roles: administrator, Access: missing})
	RequireFields(t, "create an administrator", err, "/access/application_ids:not_found")
	if users() != before {
		t.Fatal("the refused creation stored a user")
	}
	listed, err := store.CreateUser(admin.In(ctx), control.NewUser{Email: control.NewID("a") + "@example.test", Name: "A", Password: InitialPassword, Roles: administrator, Access: SelectedApplications(applicationID)})
	if err != nil || !listed.Applications.IsAll() {
		t.Fatalf("an administrator naming a real application is created with access all: %#v, %v", listed.Applications, err)
	}

	viewer := NewUser(t, store, admin, viewerRoles(), SelectedApplications(applicationID))
	_, err = store.UpdateUser(admin.In(ctx), viewer.ID, control.UserPatch{Roles: &administrator, Access: &missing})
	RequireFields(t, "promote", err, "/access/application_ids:not_found")
	if unchanged, _ := userByID(t, store, viewer.ID); control.IsActiveAdmin(unchanged) || !isOnly(unchanged.Applications, applicationID) {
		t.Fatalf("the refused promotion changed the user: %#v", unchanged)
	}

	_, err = store.UpdateUser(admin.In(ctx), listed.ID, control.UserPatch{Access: &missing})
	RequireFields(t, "edit an administrator", err, "/access/application_ids:not_found")
}

// UserPasswordsAreComparedWhole checks that a password that only begins like
// the stored one is incorrect, at sign-in and as the current password: bcrypt
// reads at most 72 bytes, and the rest of a longer value must not be ignored.
func UserPasswordsAreComparedWhole(t *testing.T, store control.Store, admin Actor) {
	t.Helper()
	ctx := t.Context()
	longest := strings.Repeat("p", control.MaxPasswordBytes)
	person, err := store.CreateUser(admin.In(ctx), control.NewUser{Email: control.NewID("p") + "@example.test", Name: "P", Password: longest, Roles: viewerRoles(), Access: AllApplications})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.Login(ctx, person.Email, longest+"x"); !errors.Is(err, control.ErrInvalidCredentials) {
		t.Fatalf("a sign-in password with extra bytes: expected ErrInvalidCredentials, got %v", err)
	}
	actor := SignIn(t, store, person.Email, longest)
	err = store.ChangeOwnPassword(actor.In(ctx), longest+"x", "brand-new-password")
	RequireFields(t, "a current password with extra bytes", err, "/current_password:incorrect")
	if _, _, err := store.Login(ctx, person.Email, "brand-new-password"); !errors.Is(err, control.ErrInvalidCredentials) {
		t.Fatalf("the refused change must leave the password alone, got %v", err)
	}
	if err := store.ChangeOwnPassword(actor.In(ctx), longest, "brand-new-password"); err != nil {
		t.Fatalf("the exact current password must work: %v", err)
	}
}

// UserLegacyShortCurrentPasswordStillWorks checks that an account whose
// password predates the length rules, here the one the actor is signed in
// with, can still present it.
func UserLegacyShortCurrentPasswordStillWorks(t *testing.T, store control.Store, actor Actor, current string) {
	t.Helper()
	if len(current) >= control.MinPasswordLength {
		t.Fatalf("the legacy password %q is not short", current)
	}
	if err := store.ChangeOwnPassword(actor.In(t.Context()), current, "brand-new-password"); err != nil {
		t.Fatalf("a legacy short current password must work: %v", err)
	}
}

// UserDeletionKeepsAuthoredRecords checks that records a deleted user
// authored stay as they were recorded: the system settings and protection
// settings keep their editor, and a recycled event its deleter.
func UserDeletionKeepsAuthoredRecords(t *testing.T, store control.Store, admin Actor, applicationID string) {
	t.Helper()
	ctx := t.Context()
	author := NewUser(t, store, admin, []control.Role{control.RoleAdmin}, AllApplications)
	minimum := "1.2.3"
	recorded := control.UserActor(author.ID, author.Email, author.Name)
	signedIn := SignIn(t, store, author.Email, InitialPassword)
	system, err := store.UpdateSystemSettings(signedIn.In(ctx), control.SystemSettingsChange{AgentMinimumVersion: control.SettingChange{Set: &minimum}})
	if err != nil || system.UpdatedBy == nil || *system.UpdatedBy != recorded {
		t.Fatalf("the system settings must name their editor: %#v, %v", system.UpdatedBy, err)
	}
	scope := control.SettingsScope{ApplicationID: applicationID}
	current, err := store.ScopeSettings(ctx, scope)
	if err != nil {
		t.Fatal(err)
	}
	editor := control.SettingsEditor{ID: author.ID, Email: author.Email}
	enabled := true
	saved, err := store.UpdateScopeSettings(signedIn.In(ctx), scope, control.SettingsPatch{ExpectedRevision: current.Revision, Allowlist: &control.AllowlistFields{Enabled: &enabled, Entries: &[]string{"/a/*"}}})
	if err != nil || saved.UpdatedBy == nil || *saved.UpdatedBy != editor {
		t.Fatalf("the protection settings must name their editor: %#v, %v", saved.UpdatedBy, err)
	}
	event, err := store.IngestEvent(ctx, control.SecurityEvent{Type: "attack", ApplicationID: applicationID, Severity: "high", Message: "authored"})
	if err != nil {
		t.Fatal(err)
	}
	if changed, err := store.DeleteEvents(signedIn.In(ctx), []string{event.ID}); err != nil || len(changed) != 1 {
		t.Fatalf("recycle the event: %v, %v", changed, err)
	}
	deleter := control.EventDeleter{UserID: author.ID, Email: author.Email}

	if err := store.DeleteUser(admin.In(ctx), author.ID); err != nil {
		t.Fatal(err)
	}

	if kept, err := store.GetSystemSettings(ctx); err != nil || kept.UpdatedBy == nil || *kept.UpdatedBy != recorded {
		t.Fatalf("the system settings must keep the editor they recorded: %#v, %v", kept.UpdatedBy, err)
	}
	if kept, err := store.ScopeSettings(ctx, scope); err != nil || kept.UpdatedBy == nil || *kept.UpdatedBy != editor {
		t.Fatalf("the protection settings must keep the editor they recorded: %#v, %v", kept.UpdatedBy, err)
	}
	recycled, err := store.GetEvent(ctx, event.ID)
	if err != nil || recycled.DeletedAt == nil || recycled.DeletedBy == nil || *recycled.DeletedBy != deleter {
		t.Fatalf("the recycled event must stay deleted by %v as recorded: %#v, %v", deleter, recycled.DeletedBy, err)
	}
	if got := auditEntries(t, store, "user.create", author.ID); len(got) != 1 {
		t.Fatalf("audit identities must not be touched, found %#v", got)
	}
}

// UserSearchMatchesNameOrEmail checks that the search term is looked for in
// the name and in the email separately: a term that only appears when the two
// are read together matches nothing.
func UserSearchMatchesNameOrEmail(t *testing.T, store control.Store, admin Actor) {
	t.Helper()
	tag := strings.ToLower(control.NewID("s"))
	person, err := store.CreateUser(admin.In(t.Context()), control.NewUser{Email: tag + "@example.test", Name: "Bob " + tag, Password: InitialPassword, Roles: viewerRoles(), Access: AllApplications})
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

// SessionsExpireAtTheirExpiryTime checks the boundary: a session is live
// before its expiry time and gone at it, for reading and for every write that
// re-validates it. clock is the store's clock.
func SessionsExpireAtTheirExpiryTime(t *testing.T, store control.Store, admin Actor, clock *Clock) {
	t.Helper()
	ctx := t.Context()
	person := NewUser(t, store, admin, viewerRoles(), AllApplications)
	second := NewUser(t, store, admin, []control.Role{control.RoleAdmin}, AllApplications)
	session, _, err := store.Login(ctx, second.Email, InitialPassword)
	if err != nil {
		t.Fatal(err)
	}
	actor := Actor{User: control.User{ID: second.ID}, SessionToken: session.Token}
	own := SignIn(t, store, person.Email, InitialPassword)
	name := "Renamed"

	clock.Set(session.ExpiresAt.Add(-time.Second))
	if _, err := store.UserForToken(ctx, session.Token); err != nil {
		t.Fatalf("a session just before its expiry time is live: %v", err)
	}
	if _, err := store.UpdateUser(actor.In(ctx), person.ID, control.UserPatch{Name: &name}); err != nil {
		t.Fatalf("a write just before the expiry time must work: %v", err)
	}

	clock.Set(session.ExpiresAt)
	if _, err := store.UserForToken(ctx, session.Token); !errors.Is(err, control.ErrUnauthorized) {
		t.Fatalf("a session at its expiry time is gone, got %v", err)
	}
	if _, err := store.UpdateUser(actor.In(ctx), person.ID, control.UserPatch{Name: &name}); !errors.Is(err, control.ErrUnauthorized) {
		t.Fatalf("a write at the expiry time must be refused, got %v", err)
	}
	if err := store.ChangeOwnPassword(own.In(ctx), InitialPassword, "brand-new-password"); !errors.Is(err, control.ErrUnauthorized) {
		t.Fatalf("a password change at the expiry time must be refused, got %v", err)
	}
}

// UserRecordsTheLastSignIn checks, at exact times of the store's clock, that
// every successful sign-in is recorded and listed with the session expiring a
// TTL after it, that a user who never signed in has none, that a refused
// sign-in changes nothing, and that the recorded time never moves backwards:
// a sign-in made while the clock reads earlier than the recorded one (another
// replica running behind) keeps the later time. clock is the store's clock.
func UserRecordsTheLastSignIn(t *testing.T, store control.Store, admin Actor, clock *Clock) {
	t.Helper()
	ctx := t.Context()
	person := NewUser(t, store, admin, viewerRoles(), AllApplications)
	if listed, _ := userByID(t, store, person.ID); listed.LastLoginAt != nil {
		t.Fatalf("a user who never signed in has no last sign-in, got %v", listed.LastLoginAt)
	}

	requireSignIn := func(step string, at time.Time, recorded time.Time) {
		t.Helper()
		clock.Set(at)
		session, signedIn, err := store.Login(ctx, person.Email, InitialPassword)
		if err != nil {
			t.Fatalf("%s: %v", step, err)
		}
		listed, _ := userByID(t, store, person.ID)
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
	if again, _ := userByID(t, store, person.ID); again.LastLoginAt == nil || !again.LastLoginAt.Equal(first) {
		t.Fatalf("a refused sign-in must not be recorded: %v is not %v", again.LastLoginAt, first)
	}

	second := first.Add(2 * time.Hour)
	requireSignIn("a later sign-in", second, second)
	requireSignIn("a sign-in while the clock runs behind", first.Add(time.Hour), second)
}

// UserResultsCannotChangeTheStore checks that nothing a store method returns
// aliases stored state: scribbling over every mutable field of each returned
// user, from every method that returns one, leaves the account as it was.
func UserResultsCannotChangeTheStore(t *testing.T, store control.Store, admin Actor) {
	t.Helper()
	ctx := t.Context()
	person := NewUser(t, store, admin, viewerRoles(), AllApplications)
	if _, _, err := store.Login(ctx, person.Email, InitialPassword); err != nil {
		t.Fatal(err)
	}
	away := NewUser(t, store, admin, viewerRoles(), AllApplications)
	yes := true
	if _, err := store.UpdateUser(admin.In(ctx), away.ID, control.UserPatch{Disabled: &yes}); err != nil {
		t.Fatal(err)
	}
	signedIn, _ := userByID(t, store, person.ID)
	disabled, _ := userByID(t, store, away.ID)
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
			user, _ := userByID(t, store, id)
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

	_, loggedIn, err := store.Login(ctx, person.Email, InitialPassword)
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

	session, _, err := store.Login(ctx, person.Email, InitialPassword)
	if err != nil {
		t.Fatal(err)
	}
	read, err := store.UserForToken(ctx, session.Token)
	if err != nil {
		t.Fatal(err)
	}
	requireUntouched("UserForToken", func() { scribble(&read) })

	name := "Renamed"
	updated, err := store.UpdateUser(admin.In(ctx), away.ID, control.UserPatch{Name: &name})
	if err != nil {
		t.Fatal(err)
	}
	requireUntouched("UpdateUser", func() { scribble(&updated) })

	created := NewUser(t, store, admin, viewerRoles(), AllApplications)
	requireUntouched("CreateUser", func() { scribble(&created) })
	if again, _ := userByID(t, store, created.ID); !slices.Equal(again.Roles, viewerRoles()) {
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
