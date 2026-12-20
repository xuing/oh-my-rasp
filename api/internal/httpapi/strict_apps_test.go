package httpapi

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/control/storetest"
	"github.com/ohmyrasp/control-plane/internal/generated"
	"github.com/ohmyrasp/control-plane/internal/storage/migrations"
	"github.com/ohmyrasp/control-plane/internal/storage/pgtest"
	"github.com/ohmyrasp/control-plane/internal/storage/postgres"
	"github.com/ohmyrasp/control-plane/internal/storage/postgrestest"
	"github.com/ohmyrasp/control-plane/internal/tenancy"
)

func conflictOn(path string, message string) map[string]any {
	return map[string]any{
		"error":   "conflict",
		"message": message,
		"fields":  []any{map[string]any{"path": path, "code": "conflict", "message": "is already in use"}},
	}
}

func invalidField(path string, code string, message string) map[string]any {
	return map[string]any{
		"error":   "invalid_request",
		"message": control.FieldName(path) + " " + message + ".",
		"fields":  []any{map[string]any{"path": path, "code": code, "message": message}},
	}
}

func TestApplicationLifecycleOverHTTP(t *testing.T) {
	client := newTestClient(t)
	token := client.login(t)

	created := client.raw(t, http.MethodPost, "/api/v1/applications", token, nil, map[string]any{"name": "Payments API", "description": "Card payments"})
	if created.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", created.Code, created.Body.String())
	}
	body := client.request(t, http.MethodGet, "/api/v1/applications", token, nil)
	var listed map[string]any
	for _, item := range arrayValue(t, body, "items") {
		if item.(map[string]any)["name"] == "Payments API" {
			listed = item.(map[string]any)
		}
	}
	if listed == nil {
		t.Fatalf("the new application is not listed: %v", body)
	}
	if _, leaked := listed["secret"]; leaked {
		t.Fatalf("a list must never carry a secret: %v", listed)
	}
	appID := stringValue(t, listed, "id")
	envs := arrayValue(t, listed, "environments")
	if len(envs) != 1 || envs[0].(map[string]any)["name"] != "production" || envs[0].(map[string]any)["kind"] != "production" {
		t.Fatalf("an application defaults to one production environment, got %v", envs)
	}
	if fleet := objectValue(t, listed, "fleet"); fleet["total"] != float64(0) || fleet["online"] != float64(0) {
		t.Fatalf("expected an empty fleet, got %v", fleet)
	}
	if listed["secret_version"] != float64(1) || listed["description"] != "Card payments" {
		t.Fatalf("unexpected application %v", listed)
	}

	var response map[string]any
	decode(t, created.Body.Bytes(), &response)
	secret := stringValue(t, response, "secret")
	if application := objectValue(t, response, "application"); application["id"] != appID || application["secret_preview"] != secret[len(secret)-8:] {
		t.Fatalf("the create response must carry the application with its preview, got %v", response)
	}
	if _, inside := objectValue(t, response, "application")["secret"]; inside {
		t.Fatalf("the secret belongs beside the application, not inside it: %v", response)
	}

	updated := client.request(t, http.MethodPatch, "/api/v1/applications/"+appID, token, map[string]any{"expected_revision": 1, "name": "Payments", "description": ""})
	if updated["name"] != "Payments" || updated["description"] != "" || len(arrayValue(t, updated, "environments")) != 1 {
		t.Fatalf("unexpected updated application %v", updated)
	}
	fetched := client.request(t, http.MethodGet, "/api/v1/applications/"+appID, token, nil)
	if fetched["name"] != "Payments" {
		t.Fatalf("unexpected application %v", fetched)
	}

	env := client.raw(t, http.MethodPost, "/api/v1/applications/"+appID+"/environments", token, nil, map[string]any{"name": "qa", "kind": "test"})
	if env.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", env.Code, env.Body.String())
	}
	var envBody map[string]any
	decode(t, env.Body.Bytes(), &envBody)
	envID := stringValue(t, envBody, "id")
	if envBody["application_id"] != appID || envBody["kind"] != "test" {
		t.Fatalf("unexpected environment %v", envBody)
	}
	patched := client.request(t, http.MethodPatch, "/api/v1/applications/"+appID+"/environments/"+envID, token, map[string]any{"expected_revision": 1, "name": "staging", "kind": "staging"})
	if patched["name"] != "staging" || patched["kind"] != "staging" || patched["id"] != envID {
		t.Fatalf("unexpected patched environment %v", patched)
	}
	if rec := client.raw(t, http.MethodDelete, "/api/v1/applications/"+appID+"/environments/"+envID, token, nil, nil); rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204, got %d: %s", rec.Code, rec.Body.String())
	}
	missing := client.raw(t, http.MethodPatch, "/api/v1/applications/"+appID+"/environments/"+envID, token, nil, map[string]any{"expected_revision": 2, "name": "again"})
	assertErrorBody(t, missing, http.StatusNotFound, map[string]any{"error": "not_found", "message": "The requested resource does not exist."})

	for _, action := range []string{"application.create", "application.update", "environment.create", "environment.update", "environment.delete"} {
		if !client.hasAuditAction(t, action) {
			t.Errorf("expected an %s audit entry", action)
		}
	}
	if rec := client.raw(t, http.MethodDelete, "/api/v1/applications/"+appID, token, nil, nil); rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204, got %d: %s", rec.Code, rec.Body.String())
	}
	for _, request := range []struct{ method, path string }{
		{http.MethodGet, "/api/v1/applications/" + appID},
		{http.MethodPatch, "/api/v1/applications/" + appID},
		{http.MethodPost, "/api/v1/applications/" + appID + "/secret/rotate"},
		{http.MethodPost, "/api/v1/applications/" + appID + "/environments"},
	} {
		rec := client.raw(t, request.method, request.path, token, nil, map[string]any{"expected_revision": 2, "name": "x", "kind": "test", "expected_secret_version": 1})
		assertErrorBody(t, rec, http.StatusNotFound, map[string]any{"error": "not_found", "message": "The requested resource does not exist."})
	}
}

func TestApplicationAndEnvironmentNamesAreUnique(t *testing.T) {
	client := newTestClient(t)
	token := client.login(t)
	assertErrorBody(t, client.raw(t, http.MethodPost, "/api/v1/applications", token, nil, map[string]any{"name": "Demo Java Service"}),
		http.StatusConflict, conflictOn("/name", control.ErrApplicationNameTaken.Message))

	other := client.request(t, http.MethodPost, "/api/v1/applications", token, map[string]any{"name": "Ledger"})
	otherID := stringValue(t, objectValue(t, other, "application"), "id")
	assertErrorBody(t, client.raw(t, http.MethodPatch, "/api/v1/applications/"+otherID, token, nil, map[string]any{"expected_revision": 1, "name": "Demo Java Service"}),
		http.StatusConflict, conflictOn("/name", control.ErrApplicationNameTaken.Message))
	if rec := client.raw(t, http.MethodPatch, "/api/v1/applications/"+otherID, token, nil, map[string]any{"expected_revision": 1, "name": "Ledger"}); rec.Code != http.StatusOK {
		t.Fatalf("keeping the name is not a conflict, got %d: %s", rec.Code, rec.Body.String())
	}

	envs := "/api/v1/applications/app_default/environments"
	assertErrorBody(t, client.raw(t, http.MethodPost, envs, token, nil, map[string]any{"name": "production", "kind": "production"}),
		http.StatusConflict, conflictOn("/name", control.ErrEnvironmentNameTaken.Message))
	client.request(t, http.MethodPost, envs, token, map[string]any{"name": "qa", "kind": "test"})
	assertErrorBody(t, client.raw(t, http.MethodPatch, envs+"/env_default", token, nil, map[string]any{"expected_revision": 1, "name": "qa"}),
		http.StatusConflict, conflictOn("/name", control.ErrEnvironmentNameTaken.Message))
	assertErrorBody(t, client.raw(t, http.MethodPost, "/api/v1/applications", token, nil, map[string]any{"name": "Twins", "environments": []any{
		map[string]any{"name": "a", "kind": "test"}, map[string]any{"name": "a", "kind": "test"},
	}}), http.StatusConflict, conflictOn("/environments/1/name", control.ErrEnvironmentNameTaken.Message))
	// The other application may reuse a name.
	if rec := client.raw(t, http.MethodPost, "/api/v1/applications/"+otherID+"/environments", token, nil, map[string]any{"name": "qa", "kind": "test"}); rec.Code != http.StatusCreated {
		t.Fatalf("an environment name is scoped to its application, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestApplicationRequestsAreValidatedAgainstTheContract(t *testing.T) {
	client := newTestClient(t)
	token := client.login(t)
	pattern := "is not in the expected format"
	kinds := `must be one of "production", "staging", "test", "development", "other"`
	for _, tc := range []struct {
		name   string
		method string
		path   string
		body   any
		want   map[string]any
	}{
		{"missing name", http.MethodPost, "/api/v1/applications", map[string]any{}, invalidField("/name", "required", "is required")},
		{"long name", http.MethodPost, "/api/v1/applications", map[string]any{"name": strings.Repeat("n", 81)}, invalidField("/name", "too_long", "must be at most 80 characters")},
		{"padded name", http.MethodPost, "/api/v1/applications", map[string]any{"name": "x "}, invalidField("/name", "invalid_format", pattern)},
		{"null character", http.MethodPost, "/api/v1/applications", map[string]any{"name": "a\u0000b"}, invalidField("/name", "invalid_format", "must be UTF-8 text without NUL characters")},
		{"long description", http.MethodPost, "/api/v1/applications", map[string]any{"name": "ok", "description": strings.Repeat("d", 501)}, invalidField("/description", "too_long", "must be at most 500 characters")},
		{"environment name", http.MethodPost, "/api/v1/applications", map[string]any{"name": "ok", "environments": []any{map[string]any{"name": "Prod", "kind": "production"}}}, invalidField("/environments/0/name", "invalid_format", pattern)},
		{"environment kind", http.MethodPost, "/api/v1/applications", map[string]any{"name": "ok", "environments": []any{map[string]any{"name": "prod", "kind": "custom"}}}, invalidField("/environments/0/kind", "invalid", kinds)},
		{"name type", http.MethodPost, "/api/v1/applications", map[string]any{"name": 7}, invalidField("/name", "invalid_type", "must be a string")},
		{"empty application patch", http.MethodPatch, "/api/v1/applications/app_default", map[string]any{"expected_revision": 1}, invalidField("", "too_short", "must have at least 2 members")},
		{"environment create without kind", http.MethodPost, "/api/v1/applications/app_default/environments", map[string]any{"name": "qa"}, invalidField("/kind", "required", "is required")},
		{"environment create name", http.MethodPost, "/api/v1/applications/app_default/environments", map[string]any{"name": "Q A", "kind": "test"}, invalidField("/name", "invalid_format", pattern)},
		{"environment patch kind", http.MethodPatch, "/api/v1/applications/app_default/environments/env_default", map[string]any{"expected_revision": 1, "kind": "custom"}, invalidField("/kind", "invalid", kinds)},
		{"empty environment patch", http.MethodPatch, "/api/v1/applications/app_default/environments/env_default", map[string]any{"expected_revision": 1}, invalidField("", "too_short", "must have at least 2 members")},
		{"rotation without a version", http.MethodPost, "/api/v1/applications/app_default/secret/rotate", map[string]any{}, invalidField("/expected_secret_version", "required", "is required")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertErrorBody(t, client.raw(t, tc.method, tc.path, token, nil, tc.body), http.StatusBadRequest, tc.want)
		})
	}
	list := client.request(t, http.MethodGet, "/api/v1/applications", token, nil)
	if got := len(arrayValue(t, list, "items")); got != 1 {
		t.Fatalf("refused requests must create nothing, found %d applications", got)
	}
}

func TestSecretRotationShowsTheSecretOnceAndChecksTheVersion(t *testing.T) {
	client := newTestClient(t)
	token := client.login(t)
	path := "/api/v1/applications/app_default/secret/rotate"

	rotated := client.request(t, http.MethodPost, path, token, map[string]any{"expected_secret_version": 1})
	secret := stringValue(t, rotated, "secret")
	if rotated["secret_version"] != float64(2) || rotated["secret_preview"] != secret[len(secret)-8:] {
		t.Fatalf("unexpected rotation %v", rotated)
	}
	fetched := client.request(t, http.MethodGet, "/api/v1/applications/app_default", token, nil)
	if _, shown := fetched["secret"]; shown || fetched["secret_version"] != float64(2) || fetched["secret_preview"] != rotated["secret_preview"] {
		t.Fatalf("a read shows the new version and preview, never the secret: %v", fetched)
	}
	message := control.ErrSecretVersionStale.Message
	assertErrorBody(t, client.raw(t, http.MethodPost, path, token, nil, map[string]any{"expected_secret_version": 1}), http.StatusConflict, map[string]any{
		"error": "conflict", "message": message,
		"fields": []any{map[string]any{"path": "/expected_secret_version", "code": "conflict", "message": "is already in use"}},
	})
	if heartbeat := client.raw(t, http.MethodPost, "/api/v1/agents/register", "", defaultAppHeaders(), map[string]any{"environment_id": "env_default", "hostname": "h", "version": "1"}); heartbeat.Code != http.StatusUnauthorized {
		t.Fatalf("the old secret must stop working, got %d", heartbeat.Code)
	}
	again := client.request(t, http.MethodPost, path, token, map[string]any{"expected_secret_version": 2})
	if again["secret_version"] != float64(3) || again["secret"] == secret {
		t.Fatalf("expected a new secret at version 3, got %v", again)
	}
}

func TestListApplicationsReturnsTheCallersScopeWithEnvironmentsAndFleetCounts(t *testing.T) {
	client := newTestClient(t)
	token := client.login(t)
	hidden, hiddenEnv := client.createApplication(t, "Hidden")
	visible, visibleEnv := client.createApplication(t, "Visible")
	for _, target := range []struct {
		app control.Application
		env string
	}{{visible, visibleEnv}, {visible, visibleEnv}, {hidden, hiddenEnv}} {
		client.registerAgent(t, appHeaders(target.app.ID, target.app.Secret), target.env, "host")
	}
	agents, err := client.store.ListAgents(t.Context(), control.AgentQuery{Scope: tenancy.All(), ApplicationID: visible.ID})
	if err != nil || len(agents.Items) != 2 {
		t.Fatalf("expected two registered agents: %v (%v)", agents, err)
	}
	if _, err := storetest.EditAgent(client.adminActor(t).In(t.Context()), client.store, agents.Items[0].ID, control.AgentPatch{Ignored: new(true)}); err != nil {
		t.Fatal(err)
	}
	_, scoped := client.createUser(t, "scoped@example.test", []control.Role{control.RoleViewer}, tenancy.Only(visible.ID))

	names := func(token string) []string {
		var result []string
		for _, item := range arrayValue(t, client.request(t, http.MethodGet, "/api/v1/applications", token, nil), "items") {
			result = append(result, item.(map[string]any)["name"].(string))
		}
		return result
	}
	if got := strings.Join(names(token), ","); got != "Demo Java Service,Hidden,Visible" {
		t.Fatalf("an administrator lists every application by name, got %s", got)
	}
	items := arrayValue(t, client.request(t, http.MethodGet, "/api/v1/applications", scoped, nil), "items")
	if len(items) != 1 {
		t.Fatalf("a scoped user lists only their applications, got %v", items)
	}
	item := items[0].(map[string]any)
	if item["id"] != visible.ID || len(arrayValue(t, item, "environments")) != 1 {
		t.Fatalf("unexpected application %v", item)
	}
	if fleet := objectValue(t, item, "fleet"); fleet["total"] != float64(1) || fleet["online"] != float64(1) {
		t.Fatalf("the fleet counts agents that are not ignored, got %v", fleet)
	}
	if rec := client.raw(t, http.MethodGet, "/api/v1/applications/"+hidden.ID, scoped, nil, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("a scoped user cannot read another application, got %d", rec.Code)
	}
}

func TestDeletingAnEnvironmentWithAgentsIsRefusedWithTheirCount(t *testing.T) {
	client := newTestClient(t)
	token := client.login(t)
	app, envID := client.createApplication(t, "Busy")
	agentID := client.registerAgent(t, appHeaders(app.ID, app.Secret), envID, "one")
	client.registerAgent(t, appHeaders(app.ID, app.Secret), envID, "two")
	path := "/api/v1/applications/" + app.ID + "/environments/" + envID

	assertErrorBody(t, client.raw(t, http.MethodDelete, path, token, nil, nil), http.StatusConflict, map[string]any{
		"error": "conflict", "message": control.ErrEnvironmentInUse(2).Message,
	})
	if !strings.HasPrefix(control.ErrEnvironmentInUse(2).Message, "2 agents are still registered") {
		t.Fatalf("the conflict must name the count, got %q", control.ErrEnvironmentInUse(2).Message)
	}
	if _, err := client.store.DeleteAgents(client.adminActor(t).In(t.Context()), []string{agentID}); err != nil {
		t.Fatal(err)
	}
	assertErrorBody(t, client.raw(t, http.MethodDelete, path, token, nil, nil), http.StatusConflict, map[string]any{
		"error": "conflict", "message": control.ErrEnvironmentInUse(1).Message,
	})
}

func decode(t *testing.T, body []byte, into *map[string]any) {
	t.Helper()
	if err := json.Unmarshal(body, into); err != nil {
		t.Fatalf("decode response: %v; body=%s", err, body)
	}
}

// A bootstrap secret an operator chose is previewed by its last 8 characters
// only when it has at least 16, so at least half stays hidden; counted in
// characters, never bytes. Otherwise the member is absent, whoever reads it.
func TestBootstrapSecretPreviewCountsCharactersForAViewer(t *testing.T) {
	for _, tc := range []struct {
		name, secret string
		preview      string // empty: the member is absent
	}{
		{"eight ASCII characters", "demo1234", ""},
		{"twelve characters in twenty bytes", "密码测试abcdefgh", ""},
		{"sixteen characters with a multibyte one", "abcdefghé1234567", "é1234567"},
		{"sixteen ASCII characters", "0123456789abcdef", "89abcdef"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := func() time.Time { return time.Date(2026, 5, 31, 0, 0, 0, 0, time.UTC) }
			db, _ := pgtest.Schema(t, migrations.PostgresMigrationLockID)
			if err := migrations.Apply(t.Context(), db, migrations.Postgres); err != nil {
				t.Fatal(err)
			}
			store, err := postgres.NewStore(db, now).WithBootstrapAdmin(postgrestest.AdminEmail, postgrestest.AdminPassword, "")
			if err != nil {
				t.Fatal(err)
			}
			if err := store.WithBootstrapApplicationSecret(tc.secret).EnsureSeedData(t.Context()); err != nil {
				t.Fatal(err)
			}
			client := newTestClientWithServer(t, NewServer(store, slog.New(slog.NewTextHandler(bytes.NewBuffer(nil), nil))))
			_, token := client.createUser(t, "viewer@example.test", []control.Role{control.RoleViewer}, tenancy.All())

			for _, path := range []string{"/api/v1/applications", "/api/v1/applications/app_default"} {
				rec := client.raw(t, http.MethodGet, path, token, nil, nil)
				if rec.Code != http.StatusOK {
					t.Fatalf("GET %s: expected 200, got %d: %s", path, rec.Code, rec.Body.String())
				}
				var read map[string]any
				decode(t, rec.Body.Bytes(), &read)
				if items, listed := read["items"].([]any); listed {
					read = items[0].(map[string]any)
				}
				preview, present := read["secret_preview"]
				if tc.preview == "" && present {
					t.Fatalf("GET %s must omit the preview of %q, got %v", path, tc.secret, preview)
				}
				if tc.preview != "" && preview != tc.preview {
					t.Fatalf("GET %s: expected the preview %q, got %v", path, tc.preview, preview)
				}
				if strings.Contains(rec.Body.String(), tc.secret) || strings.Contains(rec.Body.String(), "********") {
					t.Fatalf("GET %s discloses or masks with placeholders: %s", path, rec.Body.String())
				}
			}
		})
	}
}

// A secret version is a 64-bit integer end to end: the largest one is a
// stale-version conflict like any other and one past it is a malformed
// number, not a conflict, an overflow or a 500.
func TestSecretRotationVersionIsA64BitInteger(t *testing.T) {
	// The generated types carry the version as an int64, not a platform int.
	var version int64 = 1
	_ = generated.SecretRotation{ExpectedSecretVersion: version}
	_ = generated.ApplicationSecret{SecretVersion: version}
	_ = generated.Application{SecretVersion: version}

	client := newTestClient(t)
	token := client.login(t)
	path := "/api/v1/applications/app_default/secret/rotate"

	largest := client.rawBody(t, http.MethodPost, path, token, nil, `{"expected_secret_version": 9223372036854775807}`)
	assertErrorBody(t, largest, http.StatusConflict, map[string]any{
		"error": "conflict", "message": control.ErrSecretVersionStale.Message,
		"fields": []any{map[string]any{"path": "/expected_secret_version", "code": "conflict", "message": "is already in use"}},
	})
	for _, body := range []string{`{"expected_secret_version": 9223372036854775808}`, `{"expected_secret_version": 1e30}`} {
		assertErrorBody(t, client.rawBody(t, http.MethodPost, path, token, nil, body), http.StatusBadRequest, map[string]any{
			"error": "invalid_request", "message": "expected_secret_version must be between -9223372036854775808 and 9223372036854775807.",
			"fields": []any{map[string]any{"path": "/expected_secret_version", "code": "out_of_range", "message": "must be between -9223372036854775808 and 9223372036854775807"}},
		})
	}
	var nothingRotated map[string]any
	decode(t, client.rawBody(t, http.MethodGet, "/api/v1/applications/app_default", token, nil, "").Body.Bytes(), &nothingRotated)
	if nothingRotated["secret_version"] != float64(1) {
		t.Fatalf("refused rotations must not advance the version, got %v", nothingRotated["secret_version"])
	}
}
