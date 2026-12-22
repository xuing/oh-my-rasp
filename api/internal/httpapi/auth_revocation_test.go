package httpapi

import (
	"net/http"
	"testing"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/control/storetest"
	"github.com/ohmyrasp/control-plane/internal/tenancy"
)

func TestLogoutRevokesSessionImmediately(t *testing.T) {
	client := newTestClient(t)
	token := client.login(t)

	me := client.raw(t, http.MethodGet, "/api/v1/me", token, nil, nil)
	if me.Code != http.StatusOK {
		t.Fatalf("expected /me 200 before logout, got %d: %s", me.Code, me.Body.String())
	}

	logout := client.raw(t, http.MethodPost, "/api/v1/auth/logout", token, nil, nil)
	if logout.Code != http.StatusNoContent {
		t.Fatalf("expected /auth/logout 204, got %d: %s", logout.Code, logout.Body.String())
	}

	after := client.raw(t, http.MethodGet, "/api/v1/me", token, nil, nil)
	if after.Code != http.StatusUnauthorized {
		t.Fatalf("expected /me 401 after logout, got %d: %s", after.Code, after.Body.String())
	}

	secondLogout := client.raw(t, http.MethodPost, "/api/v1/auth/logout", token, nil, nil)
	if secondLogout.Code != http.StatusUnauthorized {
		t.Fatalf("expected revoked token on second logout to return 401, got %d", secondLogout.Code)
	}
}

func TestRoleChangeRevokesActiveUserSessions(t *testing.T) {
	client := newTestClient(t)
	user, userToken := client.createUser(t, "secops@example.test", []control.Role{control.RoleAdmin}, tenancy.All())

	before := client.raw(t, http.MethodGet, "/api/v1/users", userToken, nil, nil)
	if before.Code == http.StatusUnauthorized || before.Code == http.StatusForbidden {
		t.Fatalf("expected admin user to pass authorization on /users before downgrade, got %d: %s", before.Code, before.Body.String())
	}

	// Downgrade role from admin to viewer while keeping account enabled.
	viewer := []control.Role{control.RoleViewer}
	if _, err := storetest.EditUser(client.adminActor(t).In(t.Context()), client.store, user.ID, control.UserPatch{Roles: &viewer}); err != nil {
		t.Fatal(err)
	}

	afterDowngrade := client.raw(t, http.MethodGet, "/api/v1/me", userToken, nil, nil)
	if afterDowngrade.Code != http.StatusUnauthorized {
		t.Fatalf("expected old session to be revoked immediately after role change, got %d: %s", afterDowngrade.Code, afterDowngrade.Body.String())
	}

	// Re-login gets fresh viewer session without admin privileges.
	freshToken := client.loginAs(t, "secops@example.test")
	usersAttempt := client.raw(t, http.MethodGet, "/api/v1/users", freshToken, nil, nil)
	if usersAttempt.Code != http.StatusForbidden {
		t.Fatalf("expected downgraded viewer to receive 403 on /users, got %d: %s", usersAttempt.Code, usersAttempt.Body.String())
	}
}
