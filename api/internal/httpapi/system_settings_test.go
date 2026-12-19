package httpapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"testing"

	"github.com/ohmyrasp/control-plane/internal/control"
)

// Every signed-in user reads the settings; a member that is not set is left
// out, and a change names only the members it touches.
func TestSystemSettingsReadByEveryoneAndPatchedByMember(t *testing.T) {
	client := newTestClient(t)
	admin := client.login(t)
	_, viewer := client.createUser(t, "viewer@example.test", []control.Role{control.RoleViewer}, []string{"app_default"})

	if got := client.request(t, http.MethodGet, "/api/v1/system-settings", viewer, nil); len(got) != 0 {
		t.Fatalf("expected an empty object while nothing is set, got %v", got)
	}
	patched := client.request(t, http.MethodPatch, "/api/v1/system-settings", admin, map[string]any{"public_url": "https://rasp.example.test"})
	if patched["public_url"] != "https://rasp.example.test" || patched["agent_minimum_version"] != nil {
		t.Fatalf("expected the URL only, got %v", patched)
	}
	by := objectValue(t, patched, "updated_by")
	if by["kind"] != "user" || by["id"] != testAdminID || by["email"] != "admin@ohmyrasp.local" || patched["updated_at"] == nil {
		t.Fatalf("expected the change recorded under the administrator, got %v", patched)
	}
	second := client.request(t, http.MethodPatch, "/api/v1/system-settings", admin, map[string]any{"agent_minimum_version": "1.4.0"})
	if second["public_url"] != "https://rasp.example.test" || second["agent_minimum_version"] != "1.4.0" {
		t.Fatalf("expected the second change to keep the URL, got %v", second)
	}
	if got := client.request(t, http.MethodGet, "/api/v1/system-settings", viewer, nil); fmt.Sprint(got) != fmt.Sprint(second) {
		t.Fatalf("expected a viewer to read what the change answered\n got: %v\nwant: %v", got, second)
	}
	cleared := client.request(t, http.MethodPatch, "/api/v1/system-settings", admin, map[string]any{"clear": []string{"public_url"}})
	if _, set := cleared["public_url"]; set || cleared["agent_minimum_version"] != "1.4.0" {
		t.Fatalf("expected clearing to unset the URL only, got %v", cleared)
	}
	if !client.hasAuditAction(t, "system_settings.update") {
		t.Fatal("expected the changes to be audited")
	}
}

// Invalid members are refused together, each at its own pointer with the code
// the console localizes: those the schema catches at the edge and those only
// the domain rules know (a query, a fragment, a port).
func TestSystemSettingsRefuseWhatTheyCannotHold(t *testing.T) {
	client := newTestClient(t)
	admin := client.login(t)
	for name, tc := range map[string]struct {
		body   string
		fields []string
	}{
		"a query":            {`{"public_url":"https://rasp.example.test/?a=1"}`, []string{"/public_url invalid_format"}},
		"a fragment":         {`{"public_url":"https://rasp.example.test/#x"}`, []string{"/public_url invalid_format"}},
		"a port too high":    {`{"public_url":"https://rasp.example.test:70000"}`, []string{"/public_url invalid_format"}},
		"user info":          {`{"public_url":"https://operator@rasp.example.test"}`, []string{"/public_url invalid_format"}},
		"not a version":      {`{"agent_minimum_version":"1.2"}`, []string{"/agent_minimum_version invalid_format"}},
		"a v prefix":         {`{"agent_minimum_version":"v1.2.3"}`, []string{"/agent_minimum_version invalid_format"}},
		"set and cleared":    {`{"public_url":"https://rasp.example.test","clear":["public_url"]}`, []string{"/public_url not_allowed"}},
		"nothing":            {`{}`, []string{" too_short"}},
		"both members wrong": {`{"public_url":"ftp://x","agent_minimum_version":"x"}`, []string{"/agent_minimum_version invalid_format", "/public_url invalid_format"}},
	} {
		rec := client.rawBody(t, http.MethodPatch, "/api/v1/system-settings", admin, nil, tc.body)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: expected 400, got %d %s", name, rec.Code, rec.Body.String())
			continue
		}
		var body struct {
			Fields []struct{ Path, Code string }
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, field := range body.Fields {
			got = append(got, field.Path+" "+field.Code)
		}
		got = slices.Compact(slices.Sorted(slices.Values(got)))
		if !slices.Equal(got, tc.fields) {
			t.Errorf("%s: expected %v, got %v", name, tc.fields, got)
		}
	}
	if got := client.request(t, http.MethodGet, "/api/v1/system-settings", admin, nil); len(got) != 0 {
		t.Fatalf("expected refused changes to leave nothing set, got %v", got)
	}
}

// Only administrators change the settings; the refusal is audited.
func TestSystemSettingsAreChangedByAdministratorsOnly(t *testing.T) {
	client := newTestClient(t)
	_, engineer := client.createUser(t, "engineer@example.test", []control.Role{control.RoleSecurityEngineer}, nil)
	assertErrorBody(t, client.raw(t, http.MethodPatch, "/api/v1/system-settings", engineer, nil, map[string]any{"public_url": "https://rasp.example.test"}),
		http.StatusForbidden, map[string]any{"error": "forbidden", "message": "You do not have permission to do this."})
	if !client.hasAuditAction(t, "access.denied") {
		t.Fatal("expected the refused change to be audited")
	}
}

// The pattern the contract publishes for the minimum version, which the console
// validates its form with, is the grammar the API enforces.
func TestTheMinimumVersionPatternInTheContractIsTheGrammarTheAPIEnforces(t *testing.T) {
	patch := loadSpec().Components.Schemas["SystemSettingsPatch"].Value
	if got := patch.Properties["agent_minimum_version"].Value.Pattern; got != control.AgentVersionGrammar {
		t.Errorf("the contract says %q, the API enforces %q", got, control.AgentVersionGrammar)
	}
}
