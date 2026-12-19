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
	vkstore "github.com/ohmyrasp/control-plane/internal/storage/valkey"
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
	defaultSettings, err := store.ListSystemSettings(ctx)
	if err != nil {
		t.Fatalf("list default settings: %v", err)
	}
	for _, key := range []string{"server.public_url", "agent.minimum_version", "events.retention", "policy.canary"} {
		if !containsSetting(defaultSettings, key) {
			t.Fatalf("expected seeded setting %s in %#v", key, defaultSettings)
		}
	}
	defaultApplicationSettings, err := store.ListApplicationSettings(ctx, defaultAppID, "")
	if err != nil {
		t.Fatalf("list default application settings: %v", err)
	}
	for _, key := range []string{"alerts.delivery", "protection.allowlist", "protection.hardening", "dependency.vulnerability_policy"} {
		if !containsApplicationSetting(defaultApplicationSettings, key) {
			t.Fatalf("expected seeded application setting %s in %#v", key, defaultApplicationSettings)
		}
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
	adminActor := control.Actor{UserID: session.UserID, SessionToken: session.Token}
	analyst, err := store.CreateUser(ctx, adminActor, control.NewUser{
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
	disabledAnalyst, err := store.UpdateUser(ctx, adminActor, analyst.ID, control.UserPatch{Roles: &viewerRoles, Disabled: &disable})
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

	app, err := store.CreateApplication(ctx, admin.ID, control.Application{
		Name:        fmt.Sprintf("Payments API %d", suffix),
		Description: "PCI scoped service",
	})
	if err != nil {
		t.Fatalf("create app: %v", err)
	}
	if app.Secret == "" {
		t.Fatal("expected one-time application secret")
	}
	env, err := store.CreateEnvironment(ctx, admin.ID, app.ID, control.Environment{Name: "staging", Kind: "staging"})
	if err != nil {
		t.Fatalf("create env: %v", err)
	}
	policy, err := store.CreatePolicy(ctx, admin.ID, control.PolicyDraft{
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
	v2, created, err := store.CreatePolicyVersion(ctx, admin.ID, policy.ID, []control.Rule{{
		Name:       "Log command execution",
		Hook:       "command",
		Algorithm:  "command_userinput",
		Action:     "log",
		Severity:   "medium",
		Expression: "sh",
	}}, "")
	if err != nil || !created || v2.Version != 2 {
		t.Fatalf("add policy v2: version=%d created=%v err=%v", v2.Version, created, err)
	}
	if again, created, err := store.CreatePolicyVersion(ctx, admin.ID, policy.ID, v1.Rules, ""); err != nil || created || again.Version != 1 {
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
		return store.ChangePolicyAssignment(ctx, admin.ID, draft, current.Revision)
	}
	first, err := assign(control.AssignmentDraft{Action: control.AssignPolicy, PolicyID: new(policy.ID), Version: new(1)})
	if err != nil {
		t.Fatalf("assign v1: %v", err)
	}

	agent, err := store.RegisterAgent(ctx, app.ID, app.Secret, control.Agent{
		EnvironmentID: env.ID,
		Hostname:      "payments-1",
		Runtime:       "java",
		Version:       "1.0.0",
	})
	if err != nil {
		t.Fatalf("register agent: %v", err)
	}
	agent, err = store.HeartbeatAgent(ctx, agent.ID, "online")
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

	criticalAttackRule, err := store.CreateAlertRule(ctx, admin.ID, control.AlertRule{
		ApplicationID: app.ID,
		Name:          "Critical attack event",
		Enabled:       true,
		EventType:     "attack",
		Severity:      "critical",
		Condition:     "severity == critical",
		Target:        "security-operations",
	})
	if err != nil {
		t.Fatalf("create alert rule: %v", err)
	}
	if _, err := store.IngestEvent(ctx, control.SecurityEvent{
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
	page, err := store.ListEvents(ctx, filter, nil, 1)
	if err != nil {
		t.Fatalf("list events: %v", err)
	}
	if len(page.Items) != 1 || page.Items[0].AgentID != agent.ID || page.Items[0].Severity != "critical" {
		t.Fatalf("expected filtered attack event for agent %s in %#v", agent.ID, page.Items)
	}
	eventID := page.Items[0].ID
	if recycled, err := store.DeleteEvents(ctx, admin.ID, []string{eventID}); err != nil || len(recycled) != 1 {
		t.Fatalf("expected one recycled event, got %v %v", recycled, err)
	}
	if live, err := store.ListEvents(ctx, control.EventFilter{ApplicationID: app.ID}, nil, 10); err != nil || len(live.Items) != 0 {
		t.Fatalf("expected recycled event to leave the live list, got %#v %v", live.Items, err)
	}
	bin, err := store.ListEvents(ctx, control.EventFilter{ApplicationID: app.ID, Deleted: true}, nil, 10)
	if err != nil {
		t.Fatalf("list recycled events: %v", err)
	}
	if len(bin.Items) != 1 || bin.Items[0].DeletedAt == nil || bin.Items[0].DeletedBy == nil || bin.Items[0].DeletedBy.UserID != admin.ID {
		t.Fatalf("expected deleted event metadata, got %#v", bin.Items)
	}
	if restored, err := store.RestoreEvents(ctx, admin.ID, []string{eventID}); err != nil || len(restored) != 1 {
		t.Fatalf("expected one restored event, got %v %v", restored, err)
	}
	deliveries, err := store.ListAlertDeliveries(ctx)
	if err != nil {
		t.Fatalf("list alert deliveries: %v", err)
	}
	if !containsAlertDelivery(deliveries, criticalAttackRule.ID) {
		t.Fatalf("expected critical attack alert delivery in %#v", deliveries)
	}
	if _, err := store.IngestDependency(ctx, control.Dependency{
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
	dependencies, err := store.ListDependencies(ctx, control.DependencyQuery{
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
	if _, err := store.IngestBaselineFinding(ctx, control.BaselineFinding{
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
	findings, err := store.ListBaselineFindings(ctx, control.BaselineFindingQuery{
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
	findings, err = store.ListBaselineFindings(ctx, control.BaselineFindingQuery{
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
	totals, err := store.EventTotals(ctx, nil)
	if err != nil {
		t.Fatalf("event totals: %v", err)
	}
	if totals.ApplicationCount < 1 || totals.ByType["attack"] < 1 {
		t.Fatalf("unexpected event totals: %#v", totals)
	}
	audit, err := store.ListAuditLogs(ctx)
	if err != nil {
		t.Fatalf("audit: %v", err)
	}
	requireAudit(t, audit, "policy.version.create", policy.ID, map[string]any{"version": float64(1), "rule_count": float64(1)})
	requireAudit(t, audit, "policy.version.create", policy.ID, map[string]any{"version": float64(2), "rule_count": float64(1)})
	requireAudit(t, audit, "policy.assignment.change", first.ID, map[string]any{"action": "assign", "revision": float64(first.Revision), "scope": appScope.Key(), "policy_id": policy.ID, "version": float64(1)})
	requireAudit(t, audit, "policy.assignment.change", restoredAssignment.ID, map[string]any{"action": "restore", "revision": float64(restoredAssignment.Revision), "restored_from": first.ID})
	for _, action := range []string{"dependency.ingest", "baseline.ingest"} {
		if !containsAuditAction(audit, action) {
			t.Fatalf("expected %s audit in %#v", action, audit)
		}
	}
	for _, noisy := range []string{"agent.heartbeat", "event.ingest"} {
		if containsAuditAction(audit, noisy) {
			t.Fatalf("expected %s to be excluded from audit logs, got %#v", noisy, audit)
		}
	}
	if _, err := store.UpsertApplicationSetting(ctx, admin.ID, control.ApplicationSetting{
		ApplicationID: defaultAppID,
		Key:           "alerts.delivery",
		Value: map[string]any{
			"email_enabled": true,
			"severity":      "high",
		},
	}); err != nil {
		t.Fatalf("upsert application setting: %v", err)
	}
	settings, err := store.ListApplicationSettings(ctx, defaultAppID, "")
	if err != nil {
		t.Fatalf("list application settings: %v", err)
	}
	if !containsApplicationSetting(settings, "alerts.delivery") {
		t.Fatalf("expected persisted setting in %#v", settings)
	}
	alertRule, err := store.CreateAlertRule(ctx, admin.ID, control.AlertRule{
		Name:        "Critical crash",
		Description: "Notify on critical crashes",
		Enabled:     true,
		EventType:   "crash",
		Severity:    "critical",
		Condition:   "severity == critical",
		Target:      "platform-operations",
	})
	if err != nil {
		t.Fatalf("create alert rule: %v", err)
	}
	alertRule, err = store.UpdateAlertRule(ctx, admin.ID, alertRule.ID, control.AlertRule{
		Name:        alertRule.Name,
		Description: "Disabled for maintenance",
		Enabled:     false,
		EventType:   alertRule.EventType,
		Severity:    alertRule.Severity,
		Condition:   alertRule.Condition,
		Target:      alertRule.Target,
	})
	if err != nil {
		t.Fatalf("update alert rule: %v", err)
	}
	if alertRule.Enabled {
		t.Fatalf("expected alert rule to be disabled: %#v", alertRule)
	}
	alertRules, err := store.ListAlertRules(ctx)
	if err != nil {
		t.Fatalf("list alert rules: %v", err)
	}
	if !containsAlertRule(alertRules, alertRule.ID) {
		t.Fatalf("expected persisted alert rule in %#v", alertRules)
	}

	cleanupCutoff := now().Add(time.Hour)
	previewCleanup, err := store.MaintenanceCleanup(ctx, admin.ID, control.MaintenanceCleanupRequest{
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
	if _, err := store.MaintenanceCleanup(ctx, admin.ID, control.MaintenanceCleanupRequest{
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
	appliedCleanup, err := store.MaintenanceCleanup(ctx, admin.ID, control.MaintenanceCleanupRequest{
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
	audit, err = store.ListAuditLogs(ctx)
	if err != nil {
		t.Fatalf("audit after cleanup: %v", err)
	}
	if !containsAuditAction(audit, "maintenance.cleanup") {
		t.Fatalf("expected maintenance cleanup audit in %#v", audit)
	}

	reloaded := NewStore(db, now)
	apps, err := reloaded.ListApplications(ctx, nil)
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

func containsAuditAction(logs []control.AuditLog, action string) bool {
	for _, log := range logs {
		if log.Action == action {
			return true
		}
	}
	return false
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

func containsSetting(settings []control.SystemSetting, key string) bool {
	for _, setting := range settings {
		if setting.Key == key {
			return true
		}
	}
	return false
}

func containsApplicationSetting(settings []control.ApplicationSetting, key string) bool {
	for _, setting := range settings {
		if setting.Key == key {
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
