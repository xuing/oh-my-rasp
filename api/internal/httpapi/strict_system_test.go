package httpapi

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/tenancy"
)

// POST /api/v1/maintenance/cleanup previews or applies a cleanup for an
// administrator, refuses a request it cannot read as one, and serves no one
// without system:manage.
func TestMaintenanceCleanupIsServed(t *testing.T) {
	client := newTestClient(t)
	token := client.login(t)
	const path = "/api/v1/maintenance/cleanup"
	cleanup := func(changes map[string]any) map[string]any {
		body := map[string]any{"before": "2026-05-01T00:00:00Z", "scope": "installation", "classes": []string{"events", "alert_deliveries"}, "dry_run": true}
		for key, value := range changes {
			body[key] = value
		}
		return body
	}

	preview := client.request(t, http.MethodPost, path, token, cleanup(nil))
	if outcomes := objectValue(t, preview, "outcomes"); outcomes["postgres"] != "skipped" || outcomes["analytics"] != "skipped" || preview["dry_run"] != true {
		t.Fatalf("a dry run reports its outcomes skipped: %v", preview)
	}
	if hasCleanupAudit(t, client) {
		t.Fatal("a dry run is not audited")
	}

	for name, tc := range map[string]struct {
		changes map[string]any
		field   string
	}{
		"applied unconfirmed":                  {map[string]any{"dry_run": false}, "/confirmation"},
		"confirmed otherwise":                  {map[string]any{"dry_run": false, "confirmation": "CLEAR_OPERATIONAL_DATA"}, "/confirmation"},
		"an application without its id":        {map[string]any{"scope": "application"}, "/application_id"},
		"the installation with an application": {map[string]any{"application_id": "app_default"}, "/application_id"},
	} {
		rec := client.raw(t, http.MethodPost, path, token, nil, cleanup(tc.changes))
		var answer struct {
			Fields []struct{ Path string } `json:"fields"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &answer); rec.Code != http.StatusBadRequest || err != nil || len(answer.Fields) != 1 || answer.Fields[0].Path != tc.field {
			t.Errorf("%s: expected 400 at %s, got %d: %s", name, tc.field, rec.Code, rec.Body.String())
		}
	}

	applied := client.request(t, http.MethodPost, path, token, cleanup(map[string]any{"dry_run": false, "confirmation": "DELETE"}))
	// The test server runs without analytics.
	if outcomes := objectValue(t, applied, "outcomes"); outcomes["postgres"] != "done" || outcomes["analytics"] != "unavailable" {
		t.Fatalf("an applied cleanup reports its outcomes: %v", applied)
	}
	if !hasCleanupAudit(t, client) {
		t.Fatal("an applied cleanup is audited")
	}

	_, viewer := client.createUser(t, "viewer@example.test", []control.Role{control.RoleViewer}, tenancy.All())
	assertErrorBody(t, client.raw(t, http.MethodPost, path, viewer, nil, cleanup(nil)), http.StatusForbidden, forbidden)
}

func hasCleanupAudit(t *testing.T, client *testClient) bool {
	t.Helper()
	page, err := client.store.ListAuditLogs(t.Context(), control.AuditFilter{Action: "maintenance.cleanup"}, nil, 1)
	if err != nil {
		t.Fatal(err)
	}
	return len(page.Items) > 0
}
