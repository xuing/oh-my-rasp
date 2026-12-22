package httpapi

import (
	"net/http"
	"strings"
	"testing"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/control/storetest"
	"github.com/ohmyrasp/control-plane/internal/tenancy"
)

// A metrics scrape shows only the caller's applications, and an installation
// scrape cannot populate a cached response for an app-scoped operator.
func TestMetricsScrapeFollowsTheCallersApplications(t *testing.T) {
	client := newTestClient(t)
	admin := client.login(t)
	app, envID := client.createApplication(t, "Private reports")
	if _, err := storetest.RegisterAgent(t.Context(), client.store, app.ID, app.Secret, control.Agent{EnvironmentID: envID, Hostname: "reports-1"}); err != nil {
		t.Fatal(err)
	}
	_, scoped := client.createUser(t, "scoped@example.test", []control.Role{control.RoleSecurityEngineer}, tenancy.Only("app_default"))

	if r := client.raw(t, http.MethodGet, "/metrics", admin, nil, nil); r.Code != http.StatusOK || !strings.Contains(r.Body.String(), app.ID) {
		t.Fatalf("installation-wide scrape %d: %s", r.Code, r.Body.String())
	}
	if r := client.raw(t, http.MethodGet, "/metrics", scoped, nil, nil); r.Code != http.StatusOK || strings.Contains(r.Body.String(), app.ID) {
		t.Fatalf("scoped scrape %d: %s", r.Code, r.Body.String())
	}
	if r := client.raw(t, http.MethodGet, "/metrics", "", nil, nil); r.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous scrape: %d", r.Code)
	}
}
