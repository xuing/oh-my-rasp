package postgres

import (
	"context"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/control/storetest"
	vkstore "github.com/ohmyrasp/control-plane/internal/storage/valkey"
	"github.com/ohmyrasp/control-plane/internal/tenancy"
)

// The workflow runs on a schema of its own: it stamps its records with a
// fixed past clock, and ListAuditLogs returns the newest 500, which other
// tests' records on a shared database would push its own out of.
func TestStoreIntegrationPostgresWorkflow(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	db := openScratchDB(t)
	var err error

	now := func() time.Time { return time.Date(2026, 5, 31, 12, 0, 0, 0, time.UTC) }
	store := must(NewStore(db, now).WithBootstrapAdmin("admin@ohmyrasp.local", "postgres-test-admin-password", "Default Admin"))
	var cache *vkstore.Cache
	if addr := os.Getenv("OHMYRASP_VALKEY_TEST_ADDR"); addr != "" {
		cache, err = vkstore.New(addr, os.Getenv("OHMYRASP_VALKEY_TEST_USERNAME"), os.Getenv("OHMYRASP_VALKEY_TEST_PASSWORD"))
		if err != nil {
			t.Fatalf("new valkey cache: %v", err)
		}
		defer cache.Close()
		// Isolate from the valkey package's integration test, which runs
		// concurrently under `go test ./...` against the same server.
		cache.WithKeyNamespace(fmt.Sprintf("test:postgres:%d", time.Now().UnixNano()))
		store.WithSessionCache(cache)
	}
	if err := store.EnsureSeedData(ctx); err != nil {
		t.Fatalf("seed: %v", err)
	}
	if settings, err := store.GetSystemSettings(ctx); err != nil || settings != (control.SystemSettings{Revision: 1}) {
		t.Fatalf("expected a fresh installation's settings at revision 1 with nothing set, got %#v (%v)", settings, err)
	}
	session, admin, err := store.Login(ctx, "admin@ohmyrasp.local", "postgres-test-admin-password")
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	if session.Token == "" || session.UserID != admin.ID {
		t.Fatalf("unexpected session: %#v admin=%#v", session, admin)
	}
	if _, err := store.UserForToken(ctx, session.Token); err != nil {
		t.Fatalf("user for token: %v", err)
	}
	if cache != nil {
		if cached, found, err := cache.GetSessionUser(ctx, hashSecret(session.Token)); err != nil || !found || cached.ID != admin.ID {
			t.Fatalf("expected valkey session cache hit, found=%v user=%#v err=%v", found, cached, err)
		}
	}

	suffix := time.Now().UnixNano()
	users, err := store.ListUsers(ctx, control.UserQuery{})
	if err != nil {
		t.Fatalf("list users: %v", err)
	}
	if !containsUser(users, admin.ID) {
		t.Fatalf("expected seeded admin user in %#v", users)
	}
	adminActor := storetest.Actor{User: admin, SessionToken: session.Token}
	analyst, err := store.CreateUser(adminActor.In(ctx), control.NewUser{
		Email:    fmt.Sprintf("analyst-%d@example.test", suffix),
		Name:     "Security Analyst",
		Password: "change-me-2",
		Roles:    []control.Role{control.RoleSecurityEngineer},
		Access:   control.UserAccess{Mode: control.AccessAll},
	})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	if analyst.PasswordHash != "" {
		t.Fatalf("expected public user without password hash: %#v", analyst)
	}
	analystSession, _, err := store.Login(ctx, analyst.Email, "change-me-2")
	if err != nil {
		t.Fatalf("login analyst: %v", err)
	}
	if _, err := store.UserForToken(ctx, analystSession.Token); err != nil {
		t.Fatalf("analyst token before disable: %v", err)
	}
	viewerRoles, disable := []control.Role{control.RoleViewer}, true
	disabledAnalyst, err := storetest.EditUser(adminActor.In(ctx), store, analyst.ID, control.UserPatch{Roles: &viewerRoles, Disabled: &disable})
	if err != nil {
		t.Fatalf("disable user: %v", err)
	}
	if disabledAnalyst.DisabledAt == nil {
		t.Fatalf("expected disabled user timestamp: %#v", disabledAnalyst)
	}
	filteredUsers, err := store.ListUsers(ctx, control.UserQuery{Search: "analyst", Role: "viewer", Status: "disabled"})
	if err != nil {
		t.Fatalf("filtered users: %v", err)
	}
	if !containsUser(filteredUsers, analyst.ID) {
		t.Fatalf("expected filtered users to include disabled analyst: %#v", filteredUsers)
	}
	if _, err := store.UserForToken(ctx, analystSession.Token); !errors.Is(err, control.ErrUnauthorized) {
		t.Fatalf("expected disabled user token to be unauthorized, got %v", err)
	}

	app, err := store.CreateApplication(adminActor.In(ctx), control.Application{
		Name:        fmt.Sprintf("Payments API %d", suffix),
		Description: "PCI scoped service",
	})
	if err != nil {
		t.Fatalf("create app: %v", err)
	}
	if app.Secret == "" {
		t.Fatal("expected one-time application secret")
	}
	env, err := store.CreateEnvironment(adminActor.In(ctx), app.ID, control.Environment{Name: "staging", Kind: "staging"})
	if err != nil {
		t.Fatalf("create env: %v", err)
	}
	policy, err := store.CreatePolicy(adminActor.In(ctx), control.PolicyDraft{
		Name: fmt.Sprintf("Default Web Protection %d", suffix),
		Rules: []control.Rule{{
			Name:       "Block SQL user input",
			Hook:       "sql",
			Algorithm:  "sql_userinput",
			Action:     "block",
			Severity:   "high",
			Expression: "' OR '1'='1",
		}},
	})
	if err != nil {
		t.Fatalf("create policy: %v", err)
	}
	if policy.LatestVersion != 1 || len(policy.Versions) != 1 {
		t.Fatalf("expected the policy to start at version 1, got %#v", policy)
	}
	v1, err := store.GetPolicyVersion(ctx, policy.ID, 1)
	if err != nil || len(v1.Rules) != 1 || v1.Rules[0].ID == "" {
		t.Fatalf("expected v1 with a minted rule id, got %#v err=%v", v1, err)
	}
	v2, created, err := store.CreatePolicyVersion(adminActor.In(ctx), policy.ID, []control.Rule{{
		Name:       "Log command execution",
		Hook:       "command",
		Algorithm:  "command_userinput",
		Action:     "log",
		Severity:   "medium",
		Expression: "sh",
	}}, "", 1)
	if err != nil || !created || v2.Version != 2 {
		t.Fatalf("add policy v2: version=%d created=%v err=%v", v2.Version, created, err)
	}
	if again, created, err := store.CreatePolicyVersion(adminActor.In(ctx), policy.ID, v1.Rules, "", 2); err != nil || created || again.Version != 1 {
		t.Fatalf("resubmitting v1's rules must answer v1, got version=%d created=%v err=%v", again.Version, created, err)
	}
	policies, err := store.ListPolicies(ctx, control.PolicyQuery{})
	if err != nil {
		t.Fatalf("list policies: %v", err)
	}
	if !containsPolicy(policies, policy.ID) {
		t.Fatalf("expected persisted policy %s in %#v", policy.ID, policies)
	}
	appScope := control.PolicyScope{Kind: control.ScopeApplication, ApplicationID: app.ID}
	assign := func(draft control.AssignmentDraft) (control.PolicyAssignment, error) {
		draft.Scope = appScope
		current, err := store.ListPolicyAssignments(ctx, control.AssignmentQuery{})
		if err != nil {
			t.Fatalf("list assignments: %v", err)
		}
		return store.ChangePolicyAssignment(adminActor.In(ctx), draft, current.Revision)
	}
	first, err := assign(control.AssignmentDraft{Action: control.AssignPolicy, PolicyID: new(policy.ID), Version: new(1)})
	if err != nil {
		t.Fatalf("assign v1: %v", err)
	}

	agent, err := storetest.RegisterAgent(ctx, store, app.ID, app.Secret, control.Agent{
		EnvironmentID: env.ID,
		Hostname:      "payments-1",
		Runtime:       "java",
		Version:       "1.0.0",
	})
	if err != nil {
		t.Fatalf("register agent: %v", err)
	}
	reporting := storetest.AsAgentOf(t, store, app)
	agent, err = store.HeartbeatAgent(reporting, agent.ID, "online")
	if err != nil {
		t.Fatalf("heartbeat: %v", err)
	}
	if agent.Status != "online" {
		t.Fatalf("expected online heartbeat, got %#v", agent)
	}
	pull := func(want int) {
		t.Helper()
		pulled, err := store.GetAgentPolicy(ctx, agent.ID)
		if err != nil {
			t.Fatalf("pull policy: %v", err)
		}
		if pulled.PolicyID != policy.ID || pulled.Version != want {
			t.Fatalf("expected %s v%d, got %s v%d", policy.ID, want, pulled.PolicyID, pulled.Version)
		}
	}
	pull(1)
	if _, err := assign(control.AssignmentDraft{Action: control.AssignPolicy, PolicyID: new(policy.ID), Version: new(2)}); err != nil {
		t.Fatalf("assign v2: %v", err)
	}
	pull(2)
	restoredAssignment, err := assign(control.AssignmentDraft{Action: control.RestoreAssignment, AssignmentID: new(first.ID)})
	if err != nil {
		t.Fatalf("restore v1: %v", err)
	}
	pull(1)

	criticalAttackRule, err := store.CreateAlertRule(adminActor.In(ctx), control.AlertRule{
		ApplicationID: app.ID,
		Name:          "Critical attack event",
		Enabled:       true,
		EventType:     "attack",
		Severity:      "critical",
		Condition:     "severity == critical",
		Target:        "https://hooks.example.test/security-operations",
	})
	if err != nil {
		t.Fatalf("create alert rule: %v", err)
	}
	if _, err := store.IngestEvent(storetest.AsAgentOf(t, store, app), control.SecurityEvent{
		Type:          "attack",
		ApplicationID: app.ID,
		EnvironmentID: env.ID,
		AgentID:       agent.ID,
		PolicyID:      policy.ID,
		PolicyVersion: 1,
		Hook:          "sql",
		Algorithm:     "sql_userinput",
		Severity:      "critical",
		Message:       "tautology detected",
		Attributes:    map[string]any{"path": "/checkout"},
	}); err != nil {
		t.Fatalf("ingest event: %v", err)
	}
	filter := control.EventFilter{Types: []string{"attack"}, ApplicationID: app.ID, AgentID: agent.ID, Severities: []string{"critical"}, Hook: "sql", PolicyID: policy.ID}
	page, err := store.ListEvents(adminActor.In(ctx), filter, nil, 1)
	if err != nil {
		t.Fatalf("list events: %v", err)
	}
	if len(page.Items) != 1 || page.Items[0].AgentID != agent.ID || page.Items[0].Severity != "critical" {
		t.Fatalf("expected filtered attack event for agent %s in %#v", agent.ID, page.Items)
	}
	eventID := page.Items[0].ID
	if recycled, err := store.DeleteEvents(adminActor.In(ctx), []string{eventID}); err != nil || len(recycled) != 1 {
		t.Fatalf("expected one recycled event, got %v %v", recycled, err)
	}
	if live, err := store.ListEvents(adminActor.In(ctx), control.EventFilter{ApplicationID: app.ID}, nil, 10); err != nil || len(live.Items) != 0 {
		t.Fatalf("expected recycled event to leave the live list, got %#v %v", live.Items, err)
	}
	bin, err := store.ListEvents(adminActor.In(ctx), control.EventFilter{ApplicationID: app.ID, Deleted: true}, nil, 10)
	if err != nil {
		t.Fatalf("list recycled events: %v", err)
	}
	if len(bin.Items) != 1 || bin.Items[0].DeletedAt == nil || bin.Items[0].DeletedBy == nil || bin.Items[0].DeletedBy.ID != admin.ID {
		t.Fatalf("expected deleted event metadata, got %#v", bin.Items)
	}
	if restored, err := store.RestoreEvents(adminActor.In(ctx), []string{eventID}); err != nil || len(restored) != 1 {
		t.Fatalf("expected one restored event, got %v %v", restored, err)
	}
	deliveries, err := store.ListAlertDeliveries(ctx, control.AlertDeliveryQuery{Scope: tenancy.All()})
	if err != nil {
		t.Fatalf("list alert deliveries: %v", err)
	}
	if !containsAlertDelivery(deliveries, criticalAttackRule.ID) {
		t.Fatalf("expected critical attack alert delivery in %#v", deliveries)
	}
	if _, err := store.IngestDependency(reporting, control.Dependency{
		ApplicationID: app.ID,
		AgentID:       agent.ID,
		Name:          "spring-web",
		Version:       "6.2.0",
		Ecosystem:     "maven",
		PackagePath:   "org/springframework/spring-web/6.2.0/spring-web-6.2.0.jar",
		Licenses:      []string{"Apache-2.0"},
		Vulnerabilities: []control.DependencyVulnerability{{
			ID:             "CVE-2026-0001",
			Severity:       "critical",
			CVSS:           9.1,
			KnownExploited: true,
			FixedVersion:   "6.2.1",
		}},
	}); err != nil {
		t.Fatalf("ingest dependency: %v", err)
	}
	dependencies, err := store.ListDependencies(adminActor.In(ctx), control.DependencyQuery{
		ApplicationID: app.ID,
		EnvironmentID: env.ID,
		Q:             "spring",
		Ecosystem:     "maven",
		MinSeverity:   "critical",
		Limit:         1,
	})
	if err != nil {
		t.Fatalf("list dependencies: %v", err)
	}
	if dependencies.Total != 1 || len(dependencies.Items) != 1 || dependencies.Items[0].Name != "spring-web" || dependencies.Items[0].AgentID != agent.ID || dependencies.Items[0].EnvironmentID != env.ID || dependencies.Items[0].PackagePath == "" || len(dependencies.Items[0].Vulnerabilities) != 1 {
		t.Fatalf("expected filtered dependency inventory to include spring-web for agent %s, got %#v", agent.ID, dependencies)
	}
	if _, err := store.IngestBaselineFinding(reporting, control.BaselineFinding{
		ApplicationID: app.ID,
		EnvironmentID: env.ID,
		AgentID:       agent.ID,
		CheckID:       "jvm.security_manager",
		Title:         "JVM security manager disabled",
		Category:      "runtime",
		Severity:      "medium",
		Status:        "warning",
		Resource:      agent.Hostname,
		Remediation:   "Enable explicit policy controls before production rollout.",
		Attributes:    map[string]any{"runtime": "java"},
	}); err != nil {
		t.Fatalf("ingest baseline finding: %v", err)
	}
	findings, err := store.ListBaselineFindings(adminActor.In(ctx), control.BaselineFindingQuery{
		ApplicationID: app.ID,
		EnvironmentID: env.ID,
		Severity:      "medium",
		Status:        "warning",
		Q:             "SECURITY_MANAGER",
		Limit:         1,
	})
	if err != nil {
		t.Fatalf("list baseline findings: %v", err)
	}
	if len(findings.Items) != 1 || findings.Items[0].CheckID != "jvm.security_manager" || findings.Items[0].Attributes["runtime"] != "java" || findings.Items[0].AgentHostname != agent.Hostname {
		t.Fatalf("expected filtered baseline finding for agent %s, got %#v", agent.ID, findings)
	}
	findings, err = store.ListBaselineFindings(adminActor.In(ctx), control.BaselineFindingQuery{
		ApplicationID: app.ID,
		Status:        "failed",
		Limit:         1,
	})
	if err != nil {
		t.Fatalf("list nonmatching baseline findings: %v", err)
	}
	if findings.Total != 0 || len(findings.Items) != 0 {
		t.Fatalf("expected failed baseline query to be empty, got %#v", findings)
	}
	totals, err := store.EventTotals(ctx, tenancy.All())
	if err != nil {
		t.Fatalf("event totals: %v", err)
	}
	if totals.ApplicationCount < 1 || totals.ByType["attack"] < 1 {
		t.Fatalf("unexpected event totals: %#v", totals)
	}
	audit := storetest.AuditLogs(t, store, control.AuditFilter{})
	requireAudit(t, audit, "policy.version.create", policy.ID, map[string]any{"version": float64(1), "rule_count": float64(1)})
	requireAudit(t, audit, "policy.version.create", policy.ID, map[string]any{"version": float64(2), "rule_count": float64(1)})
	requireAudit(t, audit, "policy.assignment.change", first.ID, map[string]any{"action": "assign", "revision": float64(first.Revision), "scope": appScope.Key(), "policy_id": policy.ID, "version": float64(1)})
	requireAudit(t, audit, "policy.assignment.change", restoredAssignment.ID, map[string]any{"action": "restore", "revision": float64(restoredAssignment.Revision), "restored_from": first.ID})
	// What agents report is not audited: neither their registration, which
	// is how they authenticate, nor what they ingest.
	for _, noisy := range []string{"agent.heartbeat", "event.ingest", "agent.register", "dependency.ingest", "baseline.ingest"} {
		if hasAuditAction(t, store, noisy) {
			t.Fatalf("expected %s to be excluded from audit logs", noisy)
		}
	}
	alertRule, err := store.CreateAlertRule(adminActor.In(ctx), control.AlertRule{
		Name:        "Critical crash",
		Description: "Notify on critical crashes",
		Enabled:     true,
		EventType:   "crash",
		Severity:    "critical",
		Condition:   "severity == critical",
		Target:      "https://hooks.example.test/platform-operations",
	})
	if err != nil {
		t.Fatalf("create alert rule: %v", err)
	}
	disabled, description := false, "Disabled for maintenance"
	alertRule, err = store.UpdateAlertRule(adminActor.In(ctx), alertRule.ID, control.AlertRulePatch{ExpectedRevision: alertRule.Revision, Description: &description, Enabled: &disabled})
	if err != nil {
		t.Fatalf("update alert rule: %v", err)
	}
	if alertRule.Enabled {
		t.Fatalf("expected alert rule to be disabled: %#v", alertRule)
	}
	alertRules, err := store.ListAlertRules(ctx, control.AlertRuleQuery{Scope: tenancy.All()})
	if err != nil {
		t.Fatalf("list alert rules: %v", err)
	}
	if !containsAlertRule(alertRules, alertRule.ID) {
		t.Fatalf("expected persisted alert rule in %#v", alertRules)
	}

	cleanupCutoff := now().Add(time.Hour)
	previewCleanup, err := store.MaintenanceCleanup(adminActor.In(ctx), control.MaintenanceCleanupRequest{
		ApplicationID:           app.ID,
		Before:                  cleanupCutoff,
		DryRun:                  true,
		IncludeEvents:           true,
		IncludeDependencies:     true,
		IncludeBaselineFindings: true,
		IncludeAlertDeliveries:  true,
	})
	if err != nil {
		t.Fatalf("preview maintenance cleanup: %v", err)
	}
	if previewCleanup.Counts["events"] == 0 || previewCleanup.Counts["dependencies"] == 0 || previewCleanup.Counts["baseline_findings"] == 0 {
		t.Fatalf("expected cleanup preview to count operational data, got %#v", previewCleanup)
	}
	if _, err := store.MaintenanceCleanup(adminActor.In(ctx), control.MaintenanceCleanupRequest{
		ApplicationID:           app.ID,
		Before:                  cleanupCutoff,
		DryRun:                  false,
		IncludeEvents:           true,
		IncludeDependencies:     true,
		IncludeBaselineFindings: true,
		IncludeAlertDeliveries:  true,
	}); err == nil {
		t.Fatalf("expected destructive cleanup without confirmation to fail")
	}
	appliedCleanup, err := store.MaintenanceCleanup(adminActor.In(ctx), control.MaintenanceCleanupRequest{
		ApplicationID:           app.ID,
		Before:                  cleanupCutoff,
		DryRun:                  false,
		IncludeEvents:           true,
		IncludeDependencies:     true,
		IncludeBaselineFindings: true,
		IncludeAlertDeliveries:  true,
		Confirmation:            "CLEAR_OPERATIONAL_DATA",
	})
	if err != nil {
		t.Fatalf("apply maintenance cleanup: %v", err)
	}
	if appliedCleanup.Counts["events"] != previewCleanup.Counts["events"] || appliedCleanup.Counts["dependencies"] != previewCleanup.Counts["dependencies"] {
		t.Fatalf("expected cleanup counts to match preview=%#v applied=%#v", previewCleanup, appliedCleanup)
	}
	eventsAfterCleanup, err := store.ListEvents(ctx, control.EventFilter{ApplicationID: app.ID}, nil, 10)
	if err != nil {
		t.Fatalf("list events after cleanup: %v", err)
	}
	if len(eventsAfterCleanup.Items) != 0 {
		t.Fatalf("expected cleanup to purge application events, got %#v", eventsAfterCleanup.Items)
	}
	if !hasAuditAction(t, store, "maintenance.cleanup") {
		t.Fatal("expected maintenance cleanup to be audited")
	}

	reloaded := NewStore(db, now)
	apps, err := reloaded.ListApplications(ctx, tenancy.All())
	if err != nil {
		t.Fatalf("reload applications: %v", err)
	}
	if !containsApplication(apps, app.ID) {
		t.Fatalf("expected persisted app %s in %#v", app.ID, apps)
	}
}

func containsEventForAgent(events []control.SecurityEvent, agentID string) bool {
	for _, event := range events {
		if event.AgentID == agentID {
			return true
		}
	}
	return false
}

// requireAudit finds the audit entry of the action on the resource and checks
// the details it must carry.
func requireAudit(t *testing.T, logs []control.AuditLog, action string, resource string, details map[string]any) {
	t.Helper()
	for _, log := range logs {
		if log.Action != action || log.Resource != resource {
			continue
		}
		matches := true
		for key, want := range details {
			matches = matches && log.Details[key] == want
		}
		if matches {
			return
		}
	}
	t.Fatalf("no %s audit of %s with %v in %#v", action, resource, details, logs)
}

func hasAuditAction(t *testing.T, store *Store, action string) bool {
	t.Helper()
	page, err := store.ListAuditLogs(t.Context(), control.AuditFilter{Action: action}, nil, 1)
	if err != nil {
		t.Fatalf("audit: %v", err)
	}
	return len(page.Items) > 0
}

func containsApplication(apps []control.Application, appID string) bool {
	for _, app := range apps {
		if app.ID == appID {
			return true
		}
	}
	return false
}

func containsUser(users []control.User, userID string) bool {
	for _, user := range users {
		if user.ID == userID {
			return true
		}
	}
	return false
}

func containsPolicy(policies []control.PolicySummary, policyID string) bool {
	for _, policy := range policies {
		if policy.ID == policyID {
			return true
		}
	}
	return false
}

func containsAlertRule(rules []control.AlertRule, id string) bool {
	for _, rule := range rules {
		if rule.ID == id {
			return true
		}
	}
	return false
}

func containsAlertDelivery(deliveries []control.AlertDelivery, ruleID string) bool {
	for _, delivery := range deliveries {
		if delivery.AlertRuleID == ruleID {
			return true
		}
	}
	return false
}
