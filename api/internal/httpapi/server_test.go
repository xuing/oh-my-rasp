package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/generated"
	"github.com/ohmyrasp/control-plane/internal/tenancy"
)

func TestAgentRegistrationHeartbeatAndPolicyPull(t *testing.T) {
	client := newTestClient(t)
	app, envID := client.createApplication(t, "Payments API")
	appAuth := appHeaders(app.ID, app.Secret)
	policyID := client.createPolicy(t, "Default Web Protection", []control.Rule{{
		Name:       "Block SQL user input",
		Hook:       "sql",
		Algorithm:  "sql_userinput",
		Action:     "block",
		Severity:   "high",
		Expression: "' OR '1'='1",
	}})
	client.assign(t, organizationScope, policyID, 1)

	agentID := client.registerAgent(t, appAuth, envID, "payments-1")
	heartbeat := client.requestWithHeaders(t, http.MethodPost, "/api/v1/agents/"+agentID+"/heartbeat", appAuth, map[string]any{
		"status": "online",
	})
	if heartbeat["status"] != "online" {
		t.Fatalf("expected online heartbeat, got %#v", heartbeat)
	}

	pulled := client.requestWithHeaders(t, http.MethodGet, "/api/v1/agents/"+agentID+"/policy", appAuth, nil)
	if pulled["version"].(float64) != 1 {
		t.Fatalf("expected policy version 1, got %#v", pulled)
	}
	rotated, err := client.store.RotateApplicationSecret(t.Context(), testAdminID, app.ID, 1)
	if err != nil || rotated.Secret == app.Secret {
		t.Fatalf("expected rotated secret to change, got %#v (%v)", rotated, err)
	}
	oldSecretHeartbeat := client.raw(t, http.MethodPost, "/api/v1/agents/"+agentID+"/heartbeat", "", appAuth, map[string]any{
		"status": "offline",
	})
	if oldSecretHeartbeat.Code != http.StatusUnauthorized {
		t.Fatalf("expected old application secret to be rejected after rotation, got %d: %s", oldSecretHeartbeat.Code, oldSecretHeartbeat.Body.String())
	}
	appAuth = appHeaders(app.ID, rotated.Secret)
	heartbeat = client.requestWithHeaders(t, http.MethodPost, "/api/v1/agents/"+agentID+"/heartbeat", appAuth, map[string]any{
		"status": "offline",
	})
	if heartbeat["status"] != "offline" {
		t.Fatalf("expected rotated secret heartbeat to succeed, got %#v", heartbeat)
	}
	if client.hasAuditAction(t, "agent.heartbeat") {
		t.Fatal("expected agent heartbeat to be excluded from audit logs")
	}
	if !client.hasAuditAction(t, "application.secret.rotate") {
		t.Fatal("expected the secret rotation to be audited")
	}
}

// A successful sign-in is audited against the user who signed in.
func TestSuccessfulSignInIsAudited(t *testing.T) {
	client := newTestClient(t)
	client.login(t)
	logs, err := client.store.ListAuditLogs(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range logs {
		if entry.Action == "auth.login" && entry.ActorID == testAdminID {
			return
		}
	}
	t.Fatalf("expected an auth.login entry for %s, got %#v", testAdminID, logs)
}

// The public version route serves anyone and the console's needs a session;
// both report the build.
func TestVersionRoutesReportTheBuild(t *testing.T) {
	client := newTestClient(t)
	anonymous := client.raw(t, http.MethodGet, "/api/v1/system/version", "", nil, nil)
	assertErrorBody(t, anonymous, http.StatusUnauthorized, map[string]any{"error": "unauthorized", "message": "Authentication is required."})
	token := client.login(t)
	for _, tc := range []struct{ path, token string }{{"/v1/version", ""}, {"/api/v1/system/version", token}} {
		version := client.request(t, http.MethodGet, tc.path, tc.token, nil)
		if stringValue(t, version, "component") != "ohmyrasp-control-api" {
			t.Fatalf("%s: expected the control API component, got %#v", tc.path, version)
		}
		stringValue(t, version, "version")
		stringValue(t, version, "go_version")
	}
}

func TestApplicationDeleteAnswersNoContentThenNotFound(t *testing.T) {
	client := newTestClient(t)
	token := client.login(t)
	app, _ := client.createApplication(t, "Retired API")

	deleted := client.raw(t, http.MethodDelete, "/api/v1/applications/"+app.ID, token, nil, nil)
	if deleted.Code != http.StatusNoContent {
		t.Fatalf("expected application delete to return 204, got %d: %s", deleted.Code, deleted.Body.String())
	}
	applications, err := client.store.ListApplications(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, listed := range applications {
		if listed.ID == app.ID {
			t.Fatalf("expected deleted application to be gone, got %#v", applications)
		}
	}
	missing := client.raw(t, http.MethodDelete, "/api/v1/applications/"+app.ID, token, nil, nil)
	if missing.Code != http.StatusNotFound {
		t.Fatalf("expected repeated delete to return 404, got %d: %s", missing.Code, missing.Body.String())
	}
	if !client.hasAuditAction(t, "application.delete") {
		t.Fatal("expected application delete audit entry")
	}
}

func TestPolicyAlgorithmCatalogListsDetectors(t *testing.T) {
	client := newTestClient(t)
	token := client.login(t)

	catalog := client.request(t, http.MethodGet, "/api/v1/policies/algorithms", token, nil)
	items := arrayValue(t, catalog, "items")
	if !containsAlgorithmCatalogItem(items, "sql", "sql_userinput") || !containsAlgorithmCatalogItem(items, "command", "command_userinput") {
		t.Fatalf("expected SQL and command algorithms in catalog, got %#v", items)
	}
}

func TestRestoringAnAssignmentChangesWhatAgentsPull(t *testing.T) {
	client := newTestClient(t)
	token := client.login(t)
	app, envID := client.createApplication(t, "Restore API")
	appAuth := appHeaders(app.ID, app.Secret)
	policyID := client.createPolicy(t, "Restore Policy",
		[]control.Rule{{Name: "Block SQL", Hook: "sql", Action: "block", Expression: "' OR '1'='1"}},
		[]control.Rule{{Name: "Log command", Hook: "command", Action: "log", Expression: "Runtime.exec"}},
	)
	first := client.assign(t, organizationScope, policyID, 1)
	agentID := client.registerAgent(t, appAuth, envID, "restore-1")
	client.assign(t, organizationScope, policyID, 2)
	if pulled := client.requestWithHeaders(t, http.MethodGet, "/api/v1/agents/"+agentID+"/policy", appAuth, nil); pulled["version"].(float64) != 2 {
		t.Fatalf("expected policy version 2 before the restore, got %#v", pulled)
	}

	revision := client.request(t, http.MethodGet, "/api/v1/policy-assignments", token, nil)["revision"]
	restored := client.request(t, http.MethodPost, "/api/v1/policy-assignments", token, map[string]any{
		"scope": map[string]any{"kind": "organization"}, "action": "restore", "assignment_id": first.ID, "expected_revision": revision,
	})
	if restored["restored_from"] != first.ID || restored["target"].(map[string]any)["version"].(float64) != 1 {
		t.Fatalf("expected the restore to assign version 1 again, got %#v", restored)
	}
	if pulled := client.requestWithHeaders(t, http.MethodGet, "/api/v1/agents/"+agentID+"/policy", appAuth, nil); pulled["version"].(float64) != 1 || pulled["policy_id"] != policyID {
		t.Fatalf("expected policy version 1 after the restore, got %#v", pulled)
	}
	agent := client.request(t, http.MethodGet, "/api/v1/agents/"+agentID, token, nil)
	effective := agent["effective_policy"].(map[string]any)
	if effective["version"].(float64) != 1 || effective["assignment_id"] != restored["id"] || effective["rollout"] != "full" || effective["scope_kind"] != "organization" {
		t.Fatalf("expected the agent view to carry the restored assignment, got %#v", effective)
	}
}

func TestApplicationAssignmentReachesOnlyItsAgents(t *testing.T) {
	client := newTestClient(t)
	appA, envAID := client.createApplication(t, "Scoped Payments API")
	appAAuth := appHeaders(appA.ID, appA.Secret)
	appB, envBID := client.createApplication(t, "Scoped Admin API")
	appBAuth := appHeaders(appB.ID, appB.Secret)
	agentAID := client.registerAgent(t, appAAuth, envAID, "payments-scoped-1")
	agentBID := client.registerAgent(t, appBAuth, envBID, "admin-scoped-1")

	policyID := client.createPolicy(t, "Scoped Policy", []control.Rule{{Name: "Block SQL", Hook: "sql", Action: "block", Expression: "' OR '1'='1"}})
	client.assign(t, applicationScope(appA.ID), policyID, 1)

	pulledA := client.requestWithHeaders(t, http.MethodGet, "/api/v1/agents/"+agentAID+"/policy", appAAuth, nil)
	if pulledA["version"].(float64) != 1 {
		t.Fatalf("expected scoped app Agent to pull policy v1, got %#v", pulledA)
	}
	pulledB := client.requestWithHeaders(t, http.MethodGet, "/api/v1/agents/"+agentBID+"/policy", appBAuth, nil)
	if pulledB["version"].(float64) != 0 || pulledB["status"] != "empty" {
		t.Fatalf("expected out-of-scope Agent to pull empty policy, got %#v", pulledB)
	}

	agentA2ID := client.registerAgent(t, appAAuth, envAID, "payments-scoped-2")
	pulledA2 := client.requestWithHeaders(t, http.MethodGet, "/api/v1/agents/"+agentA2ID+"/policy", appAAuth, nil)
	if pulledA2["version"].(float64) != 1 {
		t.Fatalf("expected new scoped app Agent to inherit policy v1, got %#v", pulledA2)
	}
}

func TestMetricsExposeOperationalSignals(t *testing.T) {
	client := newTestClient(t)
	app, envID := client.createApplication(t, "Metrics API")
	appAuth := appHeaders(app.ID, app.Secret)
	policyID := client.createPolicy(t, "Metrics Policy", []control.Rule{{Name: "Block SQL", Hook: "sql", Action: "block", Expression: "' OR '1'='1"}})
	client.assign(t, organizationScope, policyID, 1)
	agent := client.requestWithHeaders(t, http.MethodPost, "/api/v1/agents/register", appAuth, map[string]any{
		"environment_id": envID,
		"hostname":       "metrics-1",
		"runtime":        "java",
		"version":        "1.2.3",
	})
	agentID := stringValue(t, agent, "id")
	client.requestWithHeaders(t, http.MethodGet, "/api/v1/agents/"+agentID+"/policy", appAuth, nil)
	client.requestWithHeaders(t, http.MethodPost, "/api/v1/events/attack", appAuth, map[string]any{
		"application_id": app.ID,
		"environment_id": envID,
		"agent_id":       agentID,
		"policy_id":      policyID,
		"policy_version": 1,
		"hook":           "sql",
		"algorithm":      "sql_userinput",
		"severity":       "critical",
		"message":        "metrics SQL tautology blocked",
		"occurred_at":    "2026-05-31T00:00:00Z",
		"attributes":     map[string]any{"path": "/metrics", "latency_us": 1800},
	})

	response := client.raw(t, http.MethodGet, "/metrics", "", nil, nil)
	if response.Code != http.StatusOK {
		t.Fatalf("expected metrics response, got %d: %s", response.Code, response.Body.String())
	}
	body := response.Body.String()
	for _, expected := range []string{
		"ohmyrasp_api_up 1",
		"ohmyrasp_agents_total 1",
		"ohmyrasp_agents_online 1",
		`ohmyrasp_agents_by_status{application_id="` + app.ID + `",environment_id="` + envID + `",status="online"} 1`,
		`ohmyrasp_agent_last_seen_timestamp_seconds{application_id="` + app.ID + `",environment_id="` + envID + `",status="online"} `,
		`ohmyrasp_events_total{severity="critical",type=""} 1`,
		`ohmyrasp_last_event_ingested_timestamp_seconds{type="attack"} 1780185600`,
		`ohmyrasp_event_ingest_lag_seconds{type="attack"} `,
		`ohmyrasp_policy_pull_latency_seconds_count{status="success"} 1`,
		`ohmyrasp_hook_latency_p95_seconds{hook="sql"} 0.0018`,
	} {
		if !strings.Contains(body, expected) {
			t.Fatalf("expected metrics to contain %q, got:\n%s", expected, body)
		}
	}
	for _, forbidden := range []string{`agent_id="`, `hostname="`, `version="`} {
		if strings.Contains(body, forbidden) {
			t.Fatalf("expected low-cardinality metrics to omit %q, got:\n%s", forbidden, body)
		}
	}
}

func TestAgentReportRoutesDecodeAuthenticateAndStore(t *testing.T) {
	client := newTestClient(t)
	ctx := t.Context()

	health := client.raw(t, http.MethodGet, "/healthz", "", nil, nil)
	if health.Code != http.StatusOK || health.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("expected strict health JSON response, got %d %q: %s", health.Code, health.Header().Get("Content-Type"), health.Body.String())
	}
	var healthBody map[string]any
	if err := json.Unmarshal(health.Body.Bytes(), &healthBody); err != nil {
		t.Fatalf("decode health response: %v", err)
	}
	if healthBody["status"] != "ok" {
		t.Fatalf("unexpected health response: %#v", healthBody)
	}

	token := client.login(t)
	for _, tc := range []struct {
		method  string
		path    string
		token   string
		headers map[string]string
		body    string
	}{
		{http.MethodPost, "/api/v1/auth/login", "", nil, `{"email":`},
		{http.MethodPost, "/api/v1/applications", token, nil, `{"name":`},
		{http.MethodPost, "/api/v1/alert-rules", token, nil, `{"name":`},
		{http.MethodPost, "/api/v1/events/attack", "", defaultAppHeaders(), `{"application_id":`},
		{http.MethodPost, "/api/v1/dependencies", "", defaultAppHeaders(), `{"application_id":`},
		{http.MethodPost, "/api/v1/baseline-findings", "", defaultAppHeaders(), `{"application_id":`},
	} {
		malformed := client.rawBody(t, tc.method, tc.path, tc.token, tc.headers, tc.body)
		assertErrorBody(t, malformed, http.StatusBadRequest, map[string]any{"error": "invalid_json", "message": "Request body is not valid JSON."})
	}

	unauthenticatedDependency := client.raw(t, http.MethodPost, "/api/v1/dependencies", "", nil, map[string]any{
		"application_id": "app_default",
		"name":           "blocked-lib",
	})
	if unauthenticatedDependency.Code != http.StatusUnauthorized {
		t.Fatalf("expected unauthenticated dependency report to be rejected, got %d: %s", unauthenticatedDependency.Code, unauthenticatedDependency.Body.String())
	}
	mismatchedEvent := client.raw(t, http.MethodPost, "/api/v1/events/attack", "", defaultAppHeaders(), map[string]any{
		"application_id": "other_app",
		"environment_id": "env_default",
		"agent_id":       "agt_missing",
		"severity":       "critical",
		"message":        "spoofed event",
	})
	if mismatchedEvent.Code != http.StatusUnauthorized {
		t.Fatalf("expected mismatched event app report to be rejected, got %d: %s", mismatchedEvent.Code, mismatchedEvent.Body.String())
	}

	dependency := client.requestWithHeaders(t, http.MethodPost, "/api/v1/dependencies", defaultAppHeaders(), map[string]any{
		"application_id": "app_default",
		"name":           "log4j-core",
		"version":        "2.17.2",
		"ecosystem":      "maven",
		"package_path":   "org/apache/logging/log4j/log4j-core/2.17.2/log4j-core-2.17.2.jar",
		"licenses":       []string{"Apache-2.0"},
		"vulnerabilities": []map[string]any{
			{
				"id":              "CVE-2021-45046",
				"severity":        "critical",
				"cvss":            9.0,
				"known_exploited": true,
				"fixed_version":   "2.17.3",
			},
		},
	})
	if dependency["name"] != "log4j-core" || dependency["application_id"] != "app_default" || dependency["package_path"] == "" {
		t.Fatalf("unexpected strict dependency ingest response: %#v", dependency)
	}
	if len(arrayValue(t, dependency, "licenses")) != 1 || len(arrayValue(t, dependency, "vulnerabilities")) != 1 {
		t.Fatalf("expected dependency metadata in response: %#v", dependency)
	}
	summary, err := client.store.DependencySummary(ctx, control.DependencyQuery{})
	if err != nil || summary.DependencyCount != 1 || summary.VulnerableCount != 1 || summary.KnownExploitedCount != 1 || len(summary.ByEcosystem) != 1 || summary.ByEcosystem[0].Ecosystem != "maven" || summary.BySeverity["critical"] != 1 {
		t.Fatalf("expected the reported dependency to be stored, got %#v (%v)", summary, err)
	}

	agentID := client.registerAgent(t, defaultAppHeaders(), "env_default", "strict-agent-1")
	unauthenticatedHeartbeat := client.raw(t, http.MethodPost, "/api/v1/agents/"+agentID+"/heartbeat", "", nil, map[string]any{
		"status": "online",
	})
	if unauthenticatedHeartbeat.Code != http.StatusUnauthorized {
		t.Fatalf("expected unauthenticated Agent heartbeat to be rejected, got %d: %s", unauthenticatedHeartbeat.Code, unauthenticatedHeartbeat.Body.String())
	}
	mismatchedPolicyPull := client.raw(t, http.MethodGet, "/api/v1/agents/"+agentID+"/policy", "", appHeaders("app_missing", "missing-secret"), nil)
	if mismatchedPolicyPull.Code != http.StatusUnauthorized {
		t.Fatalf("expected mismatched Agent policy pull to be rejected, got %d: %s", mismatchedPolicyPull.Code, mismatchedPolicyPull.Body.String())
	}
	baselineReport := map[string]any{
		"application_id": "app_default",
		"environment_id": "env_default",
		"agent_id":       agentID,
		"check_id":       "jvm.security_manager",
		"title":          "JVM security manager disabled",
		"category":       "runtime",
		"severity":       "medium",
		"status":         "warning",
		"resource":       "strict-agent-1",
		"remediation":    "Enable explicit policy controls before production rollout.",
		"attributes":     map[string]any{"runtime": "java"},
	}
	unauthenticatedBaseline := client.raw(t, http.MethodPost, "/api/v1/baseline-findings", "", nil, baselineReport)
	if unauthenticatedBaseline.Code != http.StatusUnauthorized {
		t.Fatalf("expected unauthenticated baseline report to be rejected, got %d: %s", unauthenticatedBaseline.Code, unauthenticatedBaseline.Body.String())
	}
	baseline := client.requestWithHeaders(t, http.MethodPost, "/api/v1/baseline-findings", defaultAppHeaders(), baselineReport)
	if baseline["check_id"] != "jvm.security_manager" || baseline["status"] != "warning" {
		t.Fatalf("unexpected baseline finding response: %#v", baseline)
	}
	findings, err := client.store.ListBaselineFindings(ctx, control.BaselineFindingQuery{ApplicationID: "app_default"})
	if err != nil || len(findings.Items) != 1 || findings.Items[0].Category != "runtime" || findings.Items[0].AgentID != agentID {
		t.Fatalf("expected the reported baseline finding to be stored, got %#v (%v)", findings, err)
	}
	for _, eventType := range []string{"hook", "performance", "crash"} {
		client.requestWithHeaders(t, http.MethodPost, "/api/v1/events/"+eventType, defaultAppHeaders(), map[string]any{
			"application_id": "app_default",
			"environment_id": "env_default",
			"agent_id":       agentID,
			"severity":       "low",
			"message":        eventType + " event",
			"hook":           "servlet",
		})
		events, err := client.store.ListEvents(ctx, control.EventFilter{Types: []string{eventType}}, nil, 10)
		if err != nil || len(events.Items) != 1 || events.Items[0].Type != eventType {
			t.Fatalf("expected one stored %s event, got %#v (%v)", eventType, events.Items, err)
		}
	}
	if !client.hasAuditAction(t, "dependency.ingest") || !client.hasAuditAction(t, "baseline.ingest") {
		t.Fatal("expected dependency and baseline ingest audit entries")
	}
}

func TestRBACRequiresAuthenticatedUser(t *testing.T) {
	client := newTestClient(t)
	response := client.raw(t, http.MethodPost, "/api/v1/applications", "", nil, map[string]any{"name": "blocked"})
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d: %s", response.Code, response.Body.String())
	}
}

// A role without the operation's permission gets 403; a granted one passes
// authorization and reaches the operation (501 while its slice has not
// landed).
func TestPermissionMatrixEnforcesHumanRoles(t *testing.T) {
	client := newTestClient(t)
	_, viewerToken := client.createUser(t, "viewer@example.test", []control.Role{control.RoleViewer}, nil)
	_, securityToken := client.createUser(t, "security@example.test", []control.Role{control.RoleSecurityEngineer}, nil)

	for _, tc := range []struct {
		name    string
		token   string
		method  string
		path    string
		body    any
		allowed bool
	}{
		{"viewer reads applications", viewerToken, http.MethodGet, "/api/v1/applications", nil, true},
		{"viewer creates an application", viewerToken, http.MethodPost, "/api/v1/applications", map[string]any{"name": "Viewer Attempt"}, false},
		{"viewer rotates a secret", viewerToken, http.MethodPost, "/api/v1/applications/app_default/secret/rotate", map[string]any{"expected_secret_version": 1}, false},
		{"viewer reads system settings", viewerToken, http.MethodGet, "/api/v1/system-settings", nil, true},
		{"security engineer creates an application", securityToken, http.MethodPost, "/api/v1/applications", map[string]any{"name": "Security Managed App"}, true},
		{"security engineer rotates a secret", securityToken, http.MethodPost, "/api/v1/applications/app_default/secret/rotate", map[string]any{"expected_secret_version": 1}, true},
		{"security engineer reads users", securityToken, http.MethodGet, "/api/v1/users", nil, false},
		{"security engineer reads audit logs", securityToken, http.MethodGet, "/api/v1/audit-logs", nil, false},
		{"security engineer changes system settings", securityToken, http.MethodPatch, "/api/v1/system-settings", map[string]any{"agent_minimum_version": "1.0.0"}, false},
		{"security engineer cleans up data", securityToken, http.MethodPost, "/api/v1/maintenance/cleanup", map[string]any{"before": "2026-05-01T00:00:00Z", "scope": "organization", "classes": []string{"events"}, "dry_run": true}, false},
	} {
		response := client.raw(t, tc.method, tc.path, tc.token, nil, tc.body)
		if tc.allowed && (response.Code == http.StatusUnauthorized || response.Code == http.StatusForbidden) {
			t.Fatalf("%s: expected authorization to pass, got %d: %s", tc.name, response.Code, response.Body.String())
		}
		if !tc.allowed {
			assertErrorBody(t, response, http.StatusForbidden, map[string]any{"error": "forbidden", "message": "You do not have permission to do this."})
		}
	}
}

func TestSingleEventIngestQueuesAlertDeliveriesWithoutAuditing(t *testing.T) {
	client := newTestClient(t)
	attackRuleID := client.createAlertRule(t, control.AlertRule{
		Name: "Critical attack event", Enabled: true, EventType: "attack", Severity: "critical",
		Condition: "severity == critical", Target: "https://hooks.example.test/security-operations",
	})
	crashRuleID := client.createAlertRule(t, control.AlertRule{
		Name: "Agent crash", Enabled: true, EventType: "crash", Severity: "high",
		Condition: "event_type == crash", Target: "https://hooks.example.test/platform-operations",
	})

	agentID := client.registerAgent(t, defaultAppHeaders(), "env_default", "audit-agent-1")
	client.requestWithHeaders(t, http.MethodPost, "/api/v1/events/attack", defaultAppHeaders(), map[string]any{
		"application_id": "app_default",
		"environment_id": "env_default",
		"agent_id":       agentID,
		"hook":           "command",
		"algorithm":      "command_userinput",
		"severity":       "critical",
		"message":        "shell metacharacters detected",
		"attributes":     map[string]any{"user_agent": "curl/8.0"},
	})
	client.requestWithHeaders(t, http.MethodPost, "/api/v1/events/crash", defaultAppHeaders(), map[string]any{
		"application_id": "app_default",
		"environment_id": "env_default",
		"agent_id":       agentID,
		"severity":       "low",
		"message":        "agent crashed",
	})
	client.requestWithHeaders(t, http.MethodPost, "/api/v1/events/error", defaultAppHeaders(), map[string]any{
		"application_id": "app_default",
		"environment_id": "env_default",
		"agent_id":       agentID,
		"hook":           "servlet",
		"severity":       "high",
		"message":        "unhandled exception captured",
		"attributes":     map[string]any{"exception_class": "java.lang.IllegalStateException"},
	})

	errorEvents, err := client.store.ListEvents(t.Context(), control.EventFilter{Types: []string{"error"}}, nil, 10)
	if err != nil || len(errorEvents.Items) != 1 || errorEvents.Items[0].Hook != "servlet" || errorEvents.Items[0].Attributes["exception_class"] != "java.lang.IllegalStateException" {
		t.Fatalf("expected the error event with its attributes, got %#v (%v)", errorEvents.Items, err)
	}
	deliveries, err := client.store.ListAlertDeliveries(t.Context())
	if err != nil || len(deliveries) != 2 {
		t.Fatalf("expected attack and crash alert deliveries, got %#v (%v)", deliveries, err)
	}
	status := map[string]string{}
	for _, delivery := range deliveries {
		status[delivery.AlertRuleID] = delivery.Status
	}
	if status[attackRuleID] != "queued" || status[crashRuleID] != "queued" {
		t.Fatalf("expected queued attack and crash deliveries, got %#v", deliveries)
	}
	if client.hasAuditAction(t, "event.ingest") {
		t.Fatal("expected event ingest to be excluded from audit logs")
	}
}

func TestHardeningOutsideRequestTravelsInTheAgentPolicy(t *testing.T) {
	client := newTestClient(t)
	appAuth := defaultAppHeaders()
	agentID := client.registerAgent(t, appAuth, "env_default", "scheduler-1")
	outsideRequest := func() any {
		t.Helper()
		pulled := client.requestWithHeaders(t, http.MethodGet, "/api/v1/agents/"+agentID+"/policy", appAuth, nil)
		return objectValue(t, objectValue(t, pulled, "config"), "hardening")["outside_request"]
	}
	save := func(envID string, value map[string]any) control.ApplicationSetting {
		t.Helper()
		setting, err := client.saveHardening(t, envID, value)
		if err != nil {
			t.Fatal(err)
		}
		return setting
	}

	if got := outsideRequest(); got != "block" {
		t.Fatalf("expected the default outside_request block, got %#v", got)
	}

	updated := save("", map[string]any{"mode": "monitor", "block_reflection_abuse": true, "block_process_execution": true, "outside_request": " LOG "})
	if got := updated.Value["outside_request"]; got != "log" {
		t.Fatalf("expected outside_request stored as log, got %#v", updated)
	}
	if got := outsideRequest(); got != "log" {
		t.Fatalf("expected the agent policy to carry outside_request log, got %#v", got)
	}

	// An environment row without the member inherits the application's value instead of meaning block.
	save("env_default", map[string]any{"mode": "enforce"})
	if got := outsideRequest(); got != "log" {
		t.Fatalf("expected the environment to inherit outside_request log, got %#v", got)
	}

	// An environment's own setting wins over the application's.
	save("env_default", map[string]any{"mode": "monitor", "outside_request": "block"})
	if got := outsideRequest(); got != "block" {
		t.Fatalf("expected the environment's outside_request block, got %#v", got)
	}

	// Null removes the member: the environment inherits again; the application takes the default.
	cleared := save("env_default", map[string]any{"mode": "monitor", "outside_request": nil})
	if _, stored := cleared.Value["outside_request"]; stored {
		t.Fatalf("expected null to remove the stored member, got %#v", cleared)
	}
	if got := outsideRequest(); got != "log" {
		t.Fatalf("expected a cleared environment member to inherit the application's log, got %#v", got)
	}
	save("", map[string]any{"mode": "monitor", "outside_request": nil})
	if got := outsideRequest(); got != "block" {
		t.Fatalf("expected the default block once both are cleared, got %#v", got)
	}

	// The agents' grammar: characters up to U+0020 around the word are ignored, nothing else is.
	if accepted := save("", map[string]any{"mode": "monitor", "outside_request": "\tLoG\u0001"}); accepted.Value["outside_request"] != "log" {
		t.Fatalf("expected padding up to U+0020 to be ignored, got %#v", accepted)
	}

	// The Kelvin sign lowercases to k in Java, Rust and Go alike: the four readers agree on it.
	if kelvin := save("", map[string]any{"mode": "monitor", "outside_request": "BLOC\u212a"}); kelvin.Value["outside_request"] != "block" {
		t.Fatalf("expected the Kelvin sign to read as k, got %#v", kelvin)
	}

	for _, bad := range []any{"sometimes", true, 1, "\u00a0log", "log\u2003", "lo\u0261"} {
		if _, err := client.saveHardening(t, "", map[string]any{"mode": "monitor", "outside_request": bad}); !errors.Is(err, control.ErrInvalid) {
			t.Fatalf("expected outside_request %#v to be refused as invalid, got %v", bad, err)
		}
	}
}

type testClient struct {
	handler http.Handler
	// store sets up and reads back state for operations the contract serves
	// through other slices.
	store control.Store
}

func newTestClient(t *testing.T) *testClient {
	t.Helper()
	now := func() time.Time { return time.Date(2026, 5, 31, 0, 0, 0, 0, time.UTC) }
	store := testMemoryStore(now)
	server := NewServer(store, slog.New(slog.NewTextHandler(bytes.NewBuffer(nil), nil)))
	return newTestClientWithServer(t, server)
}

func testMemoryStore(now func() time.Time) *control.MemoryStore {
	return must(control.NewMemoryStoreWithSeed(now, control.MemorySeed{
		AdminEmail:             "admin@ohmyrasp.local",
		AdminPassword:          "change-me",
		AdminName:              "Default Admin",
		ApplicationID:          "app_default",
		ApplicationName:        "Test Java Service",
		ApplicationDescription: "Test application",
		ApplicationSecret:      "dev-app-secret",
		EnvironmentID:          "env_default",
		EnvironmentName:        "production",
		EnvironmentKind:        "production",
	}))
}

func newTestClientWithServer(t *testing.T, server *Server) *testClient {
	t.Helper()
	return &testClient{handler: server.Routes(), store: server.store}
}

func (c *testClient) login(t *testing.T) string {
	t.Helper()
	result := c.request(t, http.MethodPost, "/api/v1/auth/login", "", map[string]any{
		"email":    "admin@ohmyrasp.local",
		"password": "change-me",
	})
	session := objectValue(t, result, "session")
	return stringValue(t, session, "token")
}

func (c *testClient) request(t *testing.T, method string, path string, token string, body any) map[string]any {
	t.Helper()
	return c.requestWithHeaders(t, method, path, authHeaders(token), body)
}

func (c *testClient) requestWithHeaders(t *testing.T, method string, path string, headers map[string]string, body any) map[string]any {
	t.Helper()
	response := c.raw(t, method, path, "", headers, body)
	if response.Code < 200 || response.Code >= 300 {
		t.Fatalf("%s %s returned %d: %s", method, path, response.Code, response.Body.String())
	}
	if response.Body.Len() == 0 {
		return map[string]any{}
	}
	var result map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatalf("decode response: %v; body=%s", err, response.Body.String())
	}
	return result
}

func (c *testClient) raw(t *testing.T, method string, path string, token string, headers map[string]string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var payload bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&payload).Encode(body); err != nil {
			t.Fatalf("encode body: %v", err)
		}
	}
	request := httptest.NewRequest(method, path, &payload)
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	for key, value := range headers {
		request.Header.Set(key, value)
	}
	response := httptest.NewRecorder()
	c.handler.ServeHTTP(response, request)
	return response
}

func (c *testClient) rawBody(t *testing.T, method string, path string, token string, headers map[string]string, body string) *httptest.ResponseRecorder {
	t.Helper()
	request := httptest.NewRequest(method, path, bytes.NewBufferString(body))
	request.Header.Set("Content-Type", "application/json")
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	for key, value := range headers {
		request.Header.Set(key, value)
	}
	response := httptest.NewRecorder()
	c.handler.ServeHTTP(response, request)
	return response
}

func authHeaders(token string) map[string]string {
	if token == "" {
		return nil
	}
	return map[string]string{"Authorization": "Bearer " + token}
}

func appHeaders(appID string, appSecret string) map[string]string {
	return map[string]string{
		"X-OhMyRasp-App-ID":     appID,
		"X-OhMyRasp-App-Secret": appSecret,
	}
}

func defaultAppHeaders() map[string]string {
	return appHeaders("app_default", "dev-app-secret")
}

// testAdminID is the seeded administrator; store fixtures act as them.
const testAdminID = "usr_admin"

// createApplication stores an application with one production environment
// and returns it, secret included, with the environment's id.
func (c *testClient) createApplication(t *testing.T, name string) (control.Application, string) {
	t.Helper()
	app, err := c.store.CreateApplication(t.Context(), testAdminID, control.Application{Name: name})
	if err != nil {
		t.Fatal(err)
	}
	env, err := c.store.CreateEnvironment(t.Context(), testAdminID, app.ID, control.Environment{Name: "production", Kind: "production"})
	if err != nil {
		t.Fatal(err)
	}
	return app, env.ID
}

func (c *testClient) registerAgent(t *testing.T, headers map[string]string, envID string, hostname string) string {
	t.Helper()
	agent := c.requestWithHeaders(t, http.MethodPost, "/api/v1/agents/register", headers, map[string]any{
		"environment_id": envID,
		"hostname":       hostname,
		"runtime":        "java",
		"version":        "1.0.0",
	})
	return stringValue(t, agent, "id")
}

// createPolicy stores an organization policy with one version per rule set
// and returns its id.
func (c *testClient) createPolicy(t *testing.T, name string, versions ...[]control.Rule) string {
	t.Helper()
	policy, err := c.store.CreatePolicy(t.Context(), testAdminID, control.PolicyDraft{Name: name, Rules: versions[0]})
	if err != nil {
		t.Fatal(err)
	}
	for _, rules := range versions[1:] {
		if _, _, err := c.store.CreatePolicyVersion(t.Context(), testAdminID, policy.ID, rules, ""); err != nil {
			t.Fatal(err)
		}
	}
	return policy.ID
}

var organizationScope = control.PolicyScope{Kind: control.ScopeOrganization}

func applicationScope(appID string) control.PolicyScope {
	return control.PolicyScope{Kind: control.ScopeApplication, ApplicationID: appID}
}

// assign assigns a policy version to every agent of the scope.
func (c *testClient) assign(t *testing.T, scope control.PolicyScope, policyID string, version int) control.PolicyAssignment {
	t.Helper()
	list, err := c.store.ListPolicyAssignments(t.Context(), control.AssignmentQuery{})
	if err != nil {
		t.Fatal(err)
	}
	row, err := c.store.ChangePolicyAssignment(t.Context(), testAdminID, control.AssignmentDraft{Scope: scope, Action: control.AssignPolicy, PolicyID: new(policyID), Version: &version}, list.Revision)
	if err != nil {
		t.Fatal(err)
	}
	return row
}

func (c *testClient) createAlertRule(t *testing.T, rule control.AlertRule) string {
	t.Helper()
	created, err := c.store.CreateAlertRule(t.Context(), testAdminID, rule)
	if err != nil {
		t.Fatal(err)
	}
	return created.ID
}

func (c *testClient) countAlertDeliveries(t *testing.T, ruleID string) int {
	t.Helper()
	deliveries, err := c.store.ListAlertDeliveries(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, delivery := range deliveries {
		if delivery.AlertRuleID == ruleID {
			count++
		}
	}
	return count
}

// testUserPassword is the password createUser gives every operator.
const testUserPassword = "change-me-2"

// createUser stores an operator with the given roles and application list
// and returns them with a session token.
func (c *testClient) createUser(t *testing.T, email string, roles []control.Role, applications tenancy.Scope) (control.User, string) {
	t.Helper()
	access := control.UserAccess{Mode: control.AccessAll}
	if applications != nil {
		access = control.UserAccess{Mode: control.AccessSelected, ApplicationIDs: applications}
	}
	user, err := c.store.CreateUser(t.Context(), c.adminActor(t), control.NewUser{Email: email, Name: "Test user", Password: testUserPassword, Roles: roles, Access: access})
	if err != nil {
		t.Fatal(err)
	}
	return user, c.loginAs(t, email)
}

// adminActor is the bootstrap administrator with a session of their own, for
// tests that change users through the store.
func (c *testClient) adminActor(t *testing.T) control.Actor {
	t.Helper()
	session, _, err := c.store.Login(t.Context(), "admin@ohmyrasp.local", "change-me")
	if err != nil {
		t.Fatal(err)
	}
	return control.Actor{UserID: session.UserID, SessionToken: session.Token}
}

func (c *testClient) loginAs(t *testing.T, email string) string {
	t.Helper()
	login := c.request(t, http.MethodPost, "/api/v1/auth/login", "", map[string]any{"email": email, "password": testUserPassword})
	return stringValue(t, objectValue(t, login, "session"), "token")
}

func (c *testClient) hasAuditAction(t *testing.T, action string) bool {
	t.Helper()
	logs, err := c.store.ListAuditLogs(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range logs {
		if entry.Action == action {
			return true
		}
	}
	return false
}

func (c *testClient) saveHardening(t *testing.T, envID string, value map[string]any) (control.ApplicationSetting, error) {
	t.Helper()
	return c.store.UpsertApplicationSetting(t.Context(), testAdminID, control.ApplicationSetting{
		ApplicationID: "app_default",
		EnvironmentID: envID,
		Key:           "protection.hardening",
		Value:         value,
	})
}

func stringValue(t *testing.T, value map[string]any, key string) string {
	t.Helper()
	raw, ok := value[key].(string)
	if !ok || raw == "" {
		t.Fatalf("expected non-empty string %q in %#v", key, value)
	}
	return raw
}

func objectValue(t *testing.T, value map[string]any, key string) map[string]any {
	t.Helper()
	raw, ok := value[key].(map[string]any)
	if !ok {
		t.Fatalf("expected object %q in %#v", key, value)
	}
	return raw
}

func arrayValue(t *testing.T, value map[string]any, key string) []any {
	t.Helper()
	raw, ok := value[key].([]any)
	if !ok {
		t.Fatalf("expected array %q in %#v", key, value)
	}
	return raw
}

func containsAlgorithmCatalogItem(items []any, hook string, algorithm string) bool {
	for _, item := range items {
		raw, ok := item.(map[string]any)
		if !ok || raw["hook"] != hook {
			continue
		}
		algorithms, ok := raw["algorithms"].([]any)
		if !ok {
			continue
		}
		for _, item := range algorithms {
			if item == algorithm {
				return true
			}
		}
	}
	return false
}

func TestHardeningSettingsReportInheritedOutsideRequest(t *testing.T) {
	client := newTestClient(t)
	appAuth := defaultAppHeaders()
	agentID := client.registerAgent(t, appAuth, "env_default", "scheduler-2")
	save := func(envID string, value map[string]any) {
		t.Helper()
		if _, err := client.saveHardening(t, envID, value); err != nil {
			t.Fatal(err)
		}
	}
	environmentSetting := func() control.ApplicationSetting {
		t.Helper()
		settings, err := client.store.ListApplicationSettings(t.Context(), "app_default", "env_default")
		if err != nil {
			t.Fatal(err)
		}
		for _, setting := range settings {
			if setting.Key == "protection.hardening" {
				return setting
			}
		}
		t.Fatal("no protection.hardening setting")
		return control.ApplicationSetting{}
	}
	check := func(label string, want string, inherited bool) {
		t.Helper()
		setting := environmentSetting()
		if got := setting.Value["outside_request"]; got != want {
			t.Fatalf("%s: expected outside_request %q, got %#v", label, want, setting)
		}
		if marked := len(setting.Inherited) == 1 && setting.Inherited[0] == "outside_request"; inherited != marked {
			t.Fatalf("%s: expected inherited=%v, got %#v", label, inherited, setting.Inherited)
		}
		if !inherited && setting.Inherited != nil {
			t.Fatalf("%s: expected no inherited member, got %#v", label, setting.Inherited)
		}
		pulled := client.requestWithHeaders(t, http.MethodGet, "/api/v1/agents/"+agentID+"/policy", appAuth, nil)
		hardening := objectValue(t, objectValue(t, pulled, "config"), "hardening")
		if hardening["outside_request"] != want {
			t.Fatalf("%s: expected the agent policy to carry %q, got %#v", label, want, hardening)
		}
		if _, leaked := hardening["inherited"]; leaked {
			t.Fatalf("%s: the inherited marker reached the agent policy: %#v", label, hardening)
		}
		if _, leaked := pulled["inherited"]; leaked {
			t.Fatalf("%s: the inherited marker reached the agent policy: %#v", label, pulled)
		}
	}

	check("environment without a row", "block", true)
	save("", map[string]any{"mode": "monitor", "outside_request": "log"})
	check("application log", "log", true)
	// The fixed console sends null for an inherited member; older clients omitted it. Both inherit.
	save("env_default", map[string]any{"mode": "enforce", "block_reflection_abuse": false, "outside_request": nil})
	check("saved another member with null", "log", true)
	save("env_default", map[string]any{"mode": "enforce"})
	check("saved another member without the member", "log", true)
	save("", map[string]any{"mode": "monitor", "outside_request": "block"})
	check("application switched to block", "block", true)
	save("env_default", map[string]any{"mode": "enforce", "outside_request": "log"})
	check("explicit environment value", "log", false)
	save("", map[string]any{"mode": "monitor", "outside_request": "block"})
	check("explicit value after an application save", "log", false)
	save("env_default", map[string]any{"mode": "enforce", "outside_request": nil})
	check("null after explicit", "block", true)
}

// must is value, or panics with err: for constructors whose input a test
// knows to be valid.
func must[T any](value T, err error) T {
	if err != nil {
		panic(err)
	}
	return value
}

// dispatchRecorder records each request object a handler receives, as the
// strict handler bound it, keyed by operation.
type dispatchRecorder struct {
	mu       sync.Mutex
	requests map[string][]any
}

func (d *dispatchRecorder) take(operation string) []any {
	d.mu.Lock()
	defer d.mu.Unlock()
	taken := d.requests[operation]
	delete(d.requests, operation)
	return taken
}

// newRecordingClient serves server's operations through serve, as Routes
// does, with a strict middleware innermost, after authorization, that
// records what reaches each handler: a request it holds was dispatched.
func newRecordingClient(t *testing.T, server *Server) (*testClient, *dispatchRecorder) {
	t.Helper()
	recorder := &dispatchRecorder{requests: map[string][]any{}}
	record := func(next generated.StrictHandlerFunc, operation string) generated.StrictHandlerFunc {
		return func(ctx context.Context, w http.ResponseWriter, r *http.Request, request any) (any, error) {
			recorder.mu.Lock()
			recorder.requests[operation] = append(recorder.requests[operation], request)
			recorder.mu.Unlock()
			return next(ctx, w, r, request)
		}
	}
	strict := generated.NewStrictHandlerWithOptions(&strictServer{server: server}, []generated.StrictMiddlewareFunc{record, server.authorize}, generated.StrictHTTPServerOptions{
		RequestErrorHandlerFunc:  server.writeRequestError,
		ResponseErrorHandlerFunc: func(w http.ResponseWriter, _ *http.Request, err error) { server.writeError(w, err) },
	})
	source := chi.NewRouter()
	generated.HandlerWithOptions(strict, generated.ChiServerOptions{BaseRouter: source, ErrorHandlerFunc: server.writeParameterError})
	return &testClient{handler: server.serve(source), store: server.store}, recorder
}
