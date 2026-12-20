package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/control/storetest"
	"github.com/ohmyrasp/control-plane/internal/tenancy"
)

func decodeObject(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode %q: %v", rec.Body.String(), err)
	}
	return body
}

func fieldError(path string, code string, message string) []any {
	return []any{map[string]any{"path": path, "code": code, "message": message}}
}

func newUserBody(email string, access map[string]any) map[string]any {
	return map[string]any{"email": email, "name": "New Person", "password": "a-good-password", "roles": []string{"viewer"}, "access": access}
}

var (
	accessAll      = map[string]any{"mode": "all", "application_ids": []string{}}
	accessSelected = func(ids ...string) map[string]any {
		// An empty list is [], never null: the contract requires an array.
		return map[string]any{"mode": "selected", "application_ids": append([]string{}, ids...)}
	}
)

// The contract requires an array for an empty selection. A decoder that
// accepted null would let a helper that sent it pass every request test, so
// the serialized request is checked on its own.
func TestRequestHelpersSerializeAnEmptySelectionAsAnArray(t *testing.T) {
	for name, access := range map[string]map[string]any{"all": accessAll, "selected": accessSelected()} {
		body, err := json.Marshal(newUserBody("empty@example.test", access))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(body), `"application_ids":[]`) {
			t.Errorf("%s: an empty selection must serialize as [], got %s", name, body)
		}
	}
}

func TestListUsersReportsRolesAccessAndDisabledState(t *testing.T) {
	c := newTestClient(t)
	token := c.login(t)
	nobody, _ := c.createUser(t, "nobody@example.test", []control.Role{control.RoleViewer}, tenancy.Only())
	scoped, _ := c.createUser(t, "scoped@example.test", []control.Role{control.RoleSecurityEngineer, control.RoleViewer}, tenancy.Only("app_default"))
	disabled, _ := c.createUser(t, "gone@example.test", []control.Role{control.RoleViewer}, tenancy.All())
	yes := true
	if _, err := storetest.EditUser(c.adminActor(t).In(t.Context()), c.store, disabled.ID, control.UserPatch{Disabled: &yes}); err != nil {
		t.Fatal(err)
	}

	items := func(query string) map[string]map[string]any {
		t.Helper()
		rec := c.raw(t, http.MethodGet, "/api/v1/users"+query, token, nil, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("list%s: %d %s", query, rec.Code, rec.Body.String())
		}
		byID := map[string]map[string]any{}
		for _, item := range arrayValue(t, decodeObject(t, rec), "items") {
			user := item.(map[string]any)
			byID[user["id"].(string)] = user
		}
		return byID
	}
	all := items("")
	if user := all[nobody.ID]; user["access"].(map[string]any)["mode"] != "selected" || len(user["access"].(map[string]any)["application_ids"].([]any)) != 0 {
		t.Fatalf("an account restricted to nothing must list as selected with no applications: %#v", user)
	}
	if user := all[scoped.ID]; !slices.Equal(toStrings(user["roles"]), []string{"security_engineer", "viewer"}) || toStrings(user["access"].(map[string]any)["application_ids"])[0] != "app_default" {
		t.Fatalf("roles and applications must be listed: %#v", user)
	}
	if user := all[disabled.ID]; user["disabled_at"] == nil {
		t.Fatalf("a disabled user must carry disabled_at: %#v", user)
	}
	if user := all[testAdminID]; user["access"].(map[string]any)["mode"] != "all" {
		t.Fatalf("administrators see every application: %#v", user)
	}
	for _, user := range all {
		if _, leaked := user["password_hash"]; leaked {
			t.Fatalf("a password hash was listed: %#v", user)
		}
	}
	if got := items("?status=disabled"); len(got) != 1 || got[disabled.ID] == nil {
		t.Fatalf("status filter: %v", got)
	}
	if got := items("?role=security_engineer&q=SCOPED"); len(got) != 1 || got[scoped.ID] == nil {
		t.Fatalf("role and search filters: %v", got)
	}
	assertErrorBody(t, c.raw(t, http.MethodGet, "/api/v1/users?status=gone", token, nil, nil), http.StatusBadRequest, map[string]any{
		"error": "invalid_request", "message": "status must be one of \"active\", \"disabled\".", "fields": fieldError("/status", "invalid", "must be one of \"active\", \"disabled\""),
	})
	viewerToken := c.loginAs(t, nobody.Email)
	assertErrorBody(t, c.raw(t, http.MethodGet, "/api/v1/users", viewerToken, nil, nil), http.StatusForbidden, forbidden)
}

func TestListUsersReportsTheLastSignIn(t *testing.T) {
	c := newTestClient(t)
	token := c.login(t)
	if rec := c.raw(t, http.MethodPost, "/api/v1/users", token, nil, newUserBody("newcomer@example.test", accessAll)); rec.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", rec.Code, rec.Body.String())
	}
	listed := func() map[string]any {
		t.Helper()
		rec := c.raw(t, http.MethodGet, "/api/v1/users?q=newcomer", token, nil, nil)
		items := arrayValue(t, decodeObject(t, rec), "items")
		if rec.Code != http.StatusOK || len(items) != 1 {
			t.Fatalf("list: %d %s", rec.Code, rec.Body.String())
		}
		return items[0].(map[string]any)
	}
	if user := listed(); hasKey(user, "last_login_at") {
		t.Fatalf("a user who never signed in omits last_login_at, not even as null: %#v", user)
	}
	if rec := c.raw(t, http.MethodPost, "/api/v1/auth/login", "", nil, map[string]any{"email": "newcomer@example.test", "password": "a-good-password"}); rec.Code != http.StatusOK {
		t.Fatalf("sign in: %d", rec.Code)
	}
	if signedIn, _ := listed()["last_login_at"].(string); signedIn == "" {
		t.Fatal("a user who signed in lists last_login_at")
	} else if _, err := time.Parse(time.RFC3339, signedIn); err != nil {
		t.Fatalf("a user who signed in lists last_login_at as a date-time: %v", err)
	}
}

func hasKey(object map[string]any, key string) bool {
	_, present := object[key]
	return present
}

func toStrings(value any) []string {
	var out []string
	for _, item := range value.([]any) {
		out = append(out, item.(string))
	}
	return out
}

var forbidden = map[string]any{"error": "forbidden", "message": "You do not have permission to do this."}

// One user reads as the list shows them; reading users is an
// administrator's, like listing them.
func TestGetUserAnswersTheUserAsListed(t *testing.T) {
	c := newTestClient(t)
	token := c.login(t)
	scoped, scopedToken := c.createUser(t, "scoped@example.test", []control.Role{control.RoleSecurityEngineer, control.RoleViewer}, tenancy.Only("app_default"))
	var listed map[string]any
	for _, item := range arrayValue(t, c.request(t, http.MethodGet, "/api/v1/users?q=scoped", token, nil), "items") {
		if user := item.(map[string]any); user["id"] == scoped.ID {
			listed = user
		}
	}
	if got := c.request(t, http.MethodGet, "/api/v1/users/"+scoped.ID, token, nil); listed == nil || !reflect.DeepEqual(got, listed) {
		t.Fatalf("expected the user as listed\n got: %v\nwant: %v", got, listed)
	}
	assertErrorBody(t, c.raw(t, http.MethodGet, "/api/v1/users/usr_missing", token, nil, nil), http.StatusNotFound, map[string]any{"error": "not_found", "message": "The requested resource does not exist."})
	assertErrorBody(t, c.raw(t, http.MethodGet, "/api/v1/users/"+testAdminID, scopedToken, nil, nil), http.StatusForbidden, map[string]any{"error": "forbidden", "message": "You do not have permission to do this."})
}

func TestCreateUser(t *testing.T) {
	c := newTestClient(t)
	token := c.login(t)

	rec := c.raw(t, http.MethodPost, "/api/v1/users", token, nil, newUserBody("Fresh@Example.test", accessSelected()))
	if rec.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", rec.Code, rec.Body.String())
	}
	created := decodeObject(t, rec)
	if created["email"] != "fresh@example.test" || created["access"].(map[string]any)["mode"] != "selected" || len(created["access"].(map[string]any)["application_ids"].([]any)) != 0 {
		t.Fatalf("selected with no applications must come back selected and empty: %#v", created)
	}
	if _, leaked := created["password_hash"]; leaked {
		t.Fatalf("the response leaked the hash: %#v", created)
	}
	if rec := c.raw(t, http.MethodPost, "/api/v1/auth/login", "", nil, map[string]any{"email": "fresh@example.test", "password": "a-good-password"}); rec.Code != http.StatusOK {
		t.Fatalf("the new user must be able to sign in: %d", rec.Code)
	}

	assertErrorBody(t, c.raw(t, http.MethodPost, "/api/v1/users", token, nil, newUserBody("FRESH@example.test", accessAll)), http.StatusConflict, map[string]any{
		"error": "conflict", "message": "A user with this email already exists.", "fields": fieldError("/email", "conflict", "is already in use"),
	})
	assertErrorBody(t, c.raw(t, http.MethodPost, "/api/v1/users", token, nil, newUserBody("other@example.test", accessSelected("app_default", "app_nowhere"))), http.StatusBadRequest, map[string]any{
		"error": "invalid_request", "message": "access.application_ids must name existing applications.", "fields": fieldError("/access/application_ids", "not_found", "must name existing applications"),
	})

	short := newUserBody("short@example.test", accessAll)
	short["password"] = "1234567"
	assertErrorBody(t, c.raw(t, http.MethodPost, "/api/v1/users", token, nil, short), http.StatusBadRequest, map[string]any{
		"error": "invalid_request", "message": "password must be at least 8 characters.", "fields": fieldError("/password", "too_short", "must be at least 8 characters"),
	})
	long := newUserBody("long@example.test", accessAll)
	long["password"] = strings.Repeat("é", 37)
	assertErrorBody(t, c.raw(t, http.MethodPost, "/api/v1/users", token, nil, long), http.StatusBadRequest, map[string]any{
		"error": "invalid_request", "message": "password must be at most 72 bytes.", "fields": fieldError("/password", "too_long", "must be at most 72 bytes"),
	})

	spaced := newUserBody("spaced@example.test", accessAll)
	spaced["password"] = "  with spaces  "
	if rec := c.raw(t, http.MethodPost, "/api/v1/users", token, nil, spaced); rec.Code != http.StatusCreated {
		t.Fatalf("create with spaces: %d %s", rec.Code, rec.Body.String())
	}
	if rec := c.raw(t, http.MethodPost, "/api/v1/auth/login", "", nil, map[string]any{"email": "spaced@example.test", "password": "  with spaces  "}); rec.Code != http.StatusOK {
		t.Fatalf("a password is used exactly as typed: %d", rec.Code)
	}

	admin := newUserBody("boss@example.test", accessSelected("app_default"))
	admin["roles"] = []string{"admin"}
	rec = c.raw(t, http.MethodPost, "/api/v1/users", token, nil, admin)
	if rec.Code != http.StatusCreated || decodeObject(t, rec)["access"].(map[string]any)["mode"] != "all" {
		t.Fatalf("an administrator is always created with access all: %d %s", rec.Code, rec.Body.String())
	}
	if !c.hasAuditAction(t, "user.create") {
		t.Fatal("creating a user must be audited")
	}
}

func TestUpdateUser(t *testing.T) {
	c := newTestClient(t)
	token := c.login(t)
	person, personToken := c.createUser(t, "person@example.test", []control.Role{control.RoleViewer}, tenancy.Only())
	path := "/api/v1/users/" + person.ID

	rec := c.raw(t, http.MethodPatch, path, token, nil, map[string]any{"expected_revision": 1, "name": "Renamed", "access": accessSelected("app_default")})
	if rec.Code != http.StatusOK {
		t.Fatalf("patch: %d %s", rec.Code, rec.Body.String())
	}
	body := decodeObject(t, rec)
	if body["name"] != "Renamed" || toStrings(body["access"].(map[string]any)["application_ids"])[0] != "app_default" || toStrings(body["roles"])[0] != "viewer" {
		t.Fatalf("only the sent members change: %#v", body)
	}
	if rec := c.raw(t, http.MethodGet, "/api/v1/me", personToken, nil, nil); rec.Code != http.StatusOK {
		t.Fatalf("a rename or access change must not sign the user out: %d", rec.Code)
	}

	// The revision alone changes nothing.
	assertErrorBody(t, c.raw(t, http.MethodPatch, path, token, nil, map[string]any{"expected_revision": 2}), http.StatusBadRequest, map[string]any{
		"error": "invalid_request", "message": "Request body must have at least 2 members.", "fields": fieldError("", "too_short", "must have at least 2 members"),
	})
	assertErrorBody(t, c.raw(t, http.MethodPatch, path, token, nil, map[string]any{"expected_revision": 2, "access": accessSelected("app_nowhere")}), http.StatusBadRequest, map[string]any{
		"error": "invalid_request", "message": "access.application_ids must name existing applications.", "fields": fieldError("/access/application_ids", "not_found", "must name existing applications"),
	})
	assertErrorBody(t, c.raw(t, http.MethodPatch, "/api/v1/users/usr_missing", token, nil, map[string]any{"expected_revision": 1, "name": "X"}), http.StatusNotFound, map[string]any{"error": "not_found", "message": "The requested resource does not exist."})

	rec = c.raw(t, http.MethodPatch, path, token, nil, map[string]any{"expected_revision": 2, "disabled": true})
	if rec.Code != http.StatusOK || decodeObject(t, rec)["disabled_at"] == nil {
		t.Fatalf("disable: %d %s", rec.Code, rec.Body.String())
	}
	assertErrorBody(t, c.raw(t, http.MethodGet, "/api/v1/me", personToken, nil, nil), http.StatusUnauthorized, map[string]any{"error": "unauthorized", "message": "Authentication is required."})
	rec = c.raw(t, http.MethodPatch, path, token, nil, map[string]any{"expected_revision": 3, "disabled": false, "roles": []string{"security_engineer", "viewer"}})
	if rec.Code != http.StatusOK || decodeObject(t, rec)["disabled_at"] != nil {
		t.Fatalf("enable: %d %s", rec.Code, rec.Body.String())
	}
}

func TestCallersCannotHarmTheirOwnAccount(t *testing.T) {
	c := newTestClient(t)
	token := c.login(t)
	self := "/api/v1/users/" + testAdminID
	conflict := func(message string, fields []any) map[string]any {
		body := map[string]any{"error": "conflict", "message": message}
		if fields != nil {
			body["fields"] = fields
		}
		return body
	}
	assertErrorBody(t, c.raw(t, http.MethodPatch, self, token, nil, map[string]any{"expected_revision": 1, "disabled": true}), http.StatusConflict,
		conflict("You cannot disable your own account.", fieldError("/disabled", "conflict", "cannot be set on your own account")))
	assertErrorBody(t, c.raw(t, http.MethodPatch, self, token, nil, map[string]any{"expected_revision": 1, "roles": []string{"viewer"}}), http.StatusConflict,
		conflict("You cannot remove the administrator role from your own account.", fieldError("/roles", "conflict", "cannot remove the administrator role from your own account")))
	assertErrorBody(t, c.raw(t, http.MethodPatch, self, token, nil, map[string]any{"expected_revision": 1, "access": accessSelected()}), http.StatusConflict,
		conflict("You cannot restrict your own account.", fieldError("/access", "conflict", "cannot be restricted on your own account")))
	assertErrorBody(t, c.raw(t, http.MethodDelete, self, token, nil, nil), http.StatusConflict, conflict("You cannot delete your own account.", nil))
	assertErrorBody(t, c.raw(t, http.MethodPut, self+"/password", token, nil, map[string]any{"expected_revision": 1, "password": "another-password"}), http.StatusConflict,
		conflict("Use the change password form for your own account.", nil))
	if rec := c.raw(t, http.MethodGet, "/api/v1/me", token, nil, nil); rec.Code != http.StatusOK {
		t.Fatalf("refused changes must leave the session alone: %d", rec.Code)
	}
}

func TestDeleteUser(t *testing.T) {
	c := newTestClient(t)
	token := c.login(t)
	person, personToken := c.createUser(t, "leaving@example.test", []control.Role{control.RoleViewer}, tenancy.All())
	if rec := c.raw(t, http.MethodDelete, "/api/v1/users/"+person.ID, token, nil, nil); rec.Code != http.StatusNoContent {
		t.Fatalf("delete: %d %s", rec.Code, rec.Body.String())
	}
	assertErrorBody(t, c.raw(t, http.MethodGet, "/api/v1/me", personToken, nil, nil), http.StatusUnauthorized, map[string]any{"error": "unauthorized", "message": "Authentication is required."})
	assertErrorBody(t, c.raw(t, http.MethodDelete, "/api/v1/users/"+person.ID, token, nil, nil), http.StatusNotFound, map[string]any{"error": "not_found", "message": "The requested resource does not exist."})
	logs := storetest.AuditLogs(t, c.store, control.AuditFilter{})
	if !slices.ContainsFunc(logs, func(l control.AuditLog) bool {
		return l.Action == "user.delete" && l.Resource == person.ID && l.Details["email"] == person.Email
	}) {
		t.Fatalf("the audit trail must keep the deleted user's email: %#v", logs)
	}
}

func TestChangeOwnPassword(t *testing.T) {
	c := newTestClient(t)
	person, here := c.createUser(t, "changer@example.test", []control.Role{control.RoleViewer}, tenancy.Only("app_default"))
	elsewhere := c.loginAs(t, person.Email)
	change := func(current string, next string) *httptest.ResponseRecorder {
		return c.raw(t, http.MethodPost, "/api/v1/me/password", here, nil, map[string]any{"current_password": current, "new_password": next})
	}

	assertErrorBody(t, change("not-my-password", "a-brand-new-one"), http.StatusBadRequest, map[string]any{
		"error": "invalid_request", "message": "current_password is incorrect.", "fields": fieldError("/current_password", "incorrect", "is incorrect"),
	})
	if rec := c.raw(t, http.MethodGet, "/api/v1/me", here, nil, nil); rec.Code != http.StatusOK {
		t.Fatalf("a wrong current password must not end the session: %d", rec.Code)
	}
	assertErrorBody(t, change(testUserPassword, "short"), http.StatusBadRequest, map[string]any{
		"error": "invalid_request", "message": "new_password must be at least 8 characters.", "fields": fieldError("/new_password", "too_short", "must be at least 8 characters"),
	})
	if rec := change(testUserPassword, " a brand new one "); rec.Code != http.StatusNoContent {
		t.Fatalf("change: %d %s", rec.Code, rec.Body.String())
	}
	if rec := c.raw(t, http.MethodGet, "/api/v1/me", here, nil, nil); rec.Code != http.StatusOK {
		t.Fatalf("the session that changed the password stays: %d", rec.Code)
	}
	assertErrorBody(t, c.raw(t, http.MethodGet, "/api/v1/me", elsewhere, nil, nil), http.StatusUnauthorized, map[string]any{"error": "unauthorized", "message": "Authentication is required."})
	for password, want := range map[string]int{testUserPassword: http.StatusUnauthorized, "a brand new one": http.StatusUnauthorized, " a brand new one ": http.StatusOK} {
		if rec := c.raw(t, http.MethodPost, "/api/v1/auth/login", "", nil, map[string]any{"email": person.Email, "password": password}); rec.Code != want {
			t.Fatalf("sign-in with %q: expected %d, got %d", password, want, rec.Code)
		}
	}
	assertErrorBody(t, c.raw(t, http.MethodPost, "/api/v1/me/password", "", nil, map[string]any{"current_password": "x", "new_password": "a-brand-new-one"}), http.StatusUnauthorized, map[string]any{"error": "unauthorized", "message": "Authentication is required."})
}

func TestResetUserPassword(t *testing.T) {
	c := newTestClient(t)
	token := c.login(t)
	person, personToken := c.createUser(t, "forgetful@example.test", []control.Role{control.RoleViewer}, tenancy.All())
	path := "/api/v1/users/" + person.ID + "/password"
	assertErrorBody(t, c.raw(t, http.MethodPut, path, token, nil, map[string]any{"expected_revision": 1, "password": "short"}), http.StatusBadRequest, map[string]any{
		"error": "invalid_request", "message": "password must be at least 8 characters.", "fields": fieldError("/password", "too_short", "must be at least 8 characters"),
	})
	// The reset is an edit of the user: it answers the user at its next revision.
	if rec := c.raw(t, http.MethodPut, path, token, nil, map[string]any{"expected_revision": 1, "password": "reset-by-admin"}); rec.Code != http.StatusOK || decodeObject(t, rec)["revision"] != float64(2) {
		t.Fatalf("reset: %d %s", rec.Code, rec.Body.String())
	}
	assertErrorBody(t, c.raw(t, http.MethodGet, "/api/v1/me", personToken, nil, nil), http.StatusUnauthorized, map[string]any{"error": "unauthorized", "message": "Authentication is required."})
	if rec := c.raw(t, http.MethodPost, "/api/v1/auth/login", "", nil, map[string]any{"email": person.Email, "password": "reset-by-admin"}); rec.Code != http.StatusOK {
		t.Fatalf("the new password must work: %d", rec.Code)
	}
	assertErrorBody(t, c.raw(t, http.MethodPut, "/api/v1/users/usr_missing/password", token, nil, map[string]any{"expected_revision": 1, "password": "reset-by-admin"}), http.StatusNotFound, map[string]any{"error": "not_found", "message": "The requested resource does not exist."})
}

// An application-scoped user may change their own password and nothing else
// about users.
func TestScopedUsersOnlyChangeTheirOwnPassword(t *testing.T) {
	f := newScopeFixture(t)
	c := f.client
	for _, tc := range []struct{ method, path, operation string }{
		{http.MethodGet, "/api/v1/users", ""},
		{http.MethodPost, "/api/v1/users", "CreateUser"},
		{http.MethodPatch, "/api/v1/users/" + testAdminID, "UpdateUser"},
		{http.MethodDelete, "/api/v1/users/" + testAdminID, "DeleteUser"},
		{http.MethodPut, "/api/v1/users/" + testAdminID + "/password", "ResetUserPassword"},
	} {
		before := f.deniedWrites(t, tc.operation)
		body := map[string]any{"expected_revision": 1, "name": "x", "password": "another-password"}
		if tc.method == http.MethodPost {
			body = newUserBody("intruder@example.test", accessAll)
		}
		assertErrorBody(t, c.raw(t, tc.method, tc.path, f.token, nil, body), http.StatusForbidden, forbidden)
		if tc.operation != "" && f.deniedWrites(t, tc.operation) != before+1 {
			t.Fatalf("%s must be audited as denied", tc.operation)
		}
	}
	if rec := c.raw(t, http.MethodPost, "/api/v1/me/password", f.token, nil, map[string]any{"current_password": testUserPassword, "new_password": "my-new-password"}); rec.Code != http.StatusNoContent {
		t.Fatalf("a scoped user changes their own password: %d %s", rec.Code, rec.Body.String())
	}
}
