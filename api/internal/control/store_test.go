package control

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestValidateRulesParsesSupportedExpressions(t *testing.T) {
	validation := ValidateRules([]Rule{
		{
			Name:       "Block command",
			Hook:       "command",
			Algorithm:  "command_common",
			Action:     "block",
			Severity:   "high",
			Expression: `message contains "Runtime.exec" && attributes.source == "policy-console"`,
		},
	})
	if !validation.Valid {
		t.Fatalf("expected valid rule, got %#v", validation.Errors)
	}
}

func TestDefaultPolicyRulesCoverDefaultPolicyAlgorithms(t *testing.T) {
	catalog := SupportedPolicyAlgorithmCatalog()
	rules := DefaultPolicyRules()
	validation := ValidateRules(rules)
	if !validation.Valid {
		t.Fatalf("expected default rules to validate, got %#v", validation.Errors)
	}
	authorableCount := 0
	for _, item := range catalog.Items {
		if len(item.Algorithms) == 0 {
			t.Fatalf("expected algorithms for hook %s", item.Hook)
		}
		authorableCount += len(item.Algorithms)
	}
	if authorableCount < 125 {
		t.Fatalf("expected catalog to expose all wired primary rules and backport families (>=125), got %d", authorableCount)
	}
	expected := 0
	seen := map[string]bool{}
	for hook, algorithms := range DefaultPolicyAlgorithms {
		if len(algorithms) == 0 {
			t.Fatalf("expected default algorithms for hook %s", hook)
		}
		expected += len(algorithms)
		for _, algorithm := range algorithms {
			seen[hook+"|"+algorithm] = false
		}
	}
	if len(rules) != expected {
		t.Fatalf("expected %d default rules, got %d", expected, len(rules))
	}
	if len(rules) >= authorableCount {
		t.Fatalf("default policy rules (%d) must stay a curated subset of authorable catalog (%d)", len(rules), authorableCount)
	}
	for _, rule := range rules {
		key := rule.Hook + "|" + rule.Algorithm
		if _, ok := seen[key]; !ok {
			t.Fatalf("unexpected default rule %#v", rule)
		}
		seen[key] = true
	}
	for key, ok := range seen {
		if !ok {
			t.Fatalf("missing default rule for %s", key)
		}
	}
}

func TestValidateRulesRejectsUnsupportedRules(t *testing.T) {
	validation := ValidateRules([]Rule{
		{Name: "Bad hook", Hook: "unknown", Action: "block", Expression: "message contains test"},
		{Name: "Bad regex", Hook: "command", Action: "block", Expression: "message matches ["},
		{Name: "Bad algorithm", Hook: "command", Algorithm: "sql_regex", Action: "block", Expression: "test"},
	})
	if validation.Valid {
		t.Fatal("expected invalid rules")
	}
	joined := strings.Join(validation.Errors, "\n")
	for _, want := range []string{"hook is not supported", "regex is invalid", "algorithm is not supported"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("expected %q in errors: %#v", want, validation.Errors)
		}
	}
}

func TestRuleTestEvaluatesStructuredConditions(t *testing.T) {
	result := TestRule(
		Rule{
			Name:       "Command detector",
			Hook:       "command",
			Algorithm:  "command_common",
			Action:     "block",
			Expression: `message contains "Runtime.exec" && attributes.source == "policy-console"`,
		},
		SecurityEvent{
			Hook:      "command",
			Algorithm: "command_common",
			Severity:  "high",
			Message:   "java.lang.Runtime.exec invoked",
			Attributes: map[string]any{
				"source": "policy-console",
			},
		},
	)
	if !result.Matched || result.Confidence != 95 || result.Action != "block" {
		t.Fatalf("unexpected rule test result: %#v", result)
	}
}

func TestRuleTestRequiresAllConditions(t *testing.T) {
	result := TestRule(
		Rule{Hook: "command", Action: "block", Expression: `message contains "Runtime.exec" && severity == "critical"`},
		SecurityEvent{Hook: "command", Severity: "low", Message: "java.lang.Runtime.exec invoked", Attributes: map[string]any{}},
	)
	if result.Matched || result.Confidence != 0 {
		t.Fatalf("expected no match, got %#v", result)
	}
}

func TestMemoryStoreHashesPasswords(t *testing.T) {
	ctx := context.Background()
	now := func() time.Time { return time.Unix(1700000000, 0).UTC() }
	store := NewMemoryStoreWithSeed(now, MemorySeed{
		AdminEmail:    "admin@example.test",
		AdminPassword: "change-me-admin",
		AdminName:     "Default Admin",
	})

	admin := store.users["usr_admin"]
	if admin.PasswordHash == "change-me-admin" {
		t.Fatal("bootstrap admin password was stored as plaintext")
	}
	if !strings.HasPrefix(admin.PasswordHash, "$2") {
		t.Fatalf("expected bcrypt hash for bootstrap admin, got %q", admin.PasswordHash)
	}
	if _, _, err := store.Login(ctx, admin.Email, "change-me-admin"); err != nil {
		t.Fatalf("expected bootstrap admin login with original password: %v", err)
	}
	if _, _, err := store.Login(ctx, admin.Email, admin.PasswordHash); err == nil {
		t.Fatal("stored password hash should not authenticate as the plaintext password")
	}

	created, err := store.CreateUser(ctx, admin.ID, User{
		Email: "analyst@example.test",
		Name:  "Analyst",
		Roles: []Role{RoleViewer},
	}, "change-me-analyst")
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	if created.PasswordHash != "" {
		t.Fatalf("public user leaked password hash: %#v", created)
	}
	stored := store.users[created.ID]
	if stored.PasswordHash == "change-me-analyst" {
		t.Fatal("created user password was stored as plaintext")
	}
	if _, _, err := store.Login(ctx, created.Email, "change-me-analyst"); err != nil {
		t.Fatalf("expected created user login with original password: %v", err)
	}
	if _, _, err := store.Login(ctx, created.Email, stored.PasswordHash); err == nil {
		t.Fatal("stored password hash should not authenticate as the created user's plaintext password")
	}
}

func TestMemoryStoreAlertRulesAreApplicationScoped(t *testing.T) {
	ctx := context.Background()
	now := func() time.Time { return time.Unix(1700000000, 0).UTC() }
	store := NewMemoryStoreWithSeed(now, MemorySeed{})
	appB, err := store.CreateApplication(ctx, "usr_admin", Application{Name: "Second App"})
	if err != nil {
		t.Fatalf("create second app: %v", err)
	}
	rule, err := store.CreateAlertRule(ctx, "usr_admin", AlertRule{
		ApplicationID: "app_default",
		Name:          "App A critical attack",
		Enabled:       true,
		EventType:     "attack",
		Severity:      "critical",
		Condition:     "severity == critical",
		Target:        "secops",
	})
	if err != nil {
		t.Fatalf("create alert rule: %v", err)
	}
	if rule.ApplicationID != "app_default" {
		t.Fatalf("expected app-scoped rule, got %#v", rule)
	}
	for _, event := range []SecurityEvent{
		{ID: "evt_a", Type: "attack", ApplicationID: "app_default", EnvironmentID: "env_default", AgentID: "agt_a", Severity: "critical", Message: "A"},
		{ID: "evt_b", Type: "attack", ApplicationID: appB.ID, EnvironmentID: "env_b", AgentID: "agt_b", Severity: "critical", Message: "B"},
	} {
		if _, err := store.IngestEvent(ctx, event); err != nil {
			t.Fatalf("ingest event %s: %v", event.ID, err)
		}
	}
	aDeliveries, err := store.ListAlertDeliveries(ctx, AlertDeliveryQuery{ApplicationID: "app_default"})
	if err != nil {
		t.Fatalf("list A deliveries: %v", err)
	}
	bDeliveries, err := store.ListAlertDeliveries(ctx, AlertDeliveryQuery{ApplicationID: appB.ID})
	if err != nil {
		t.Fatalf("list B deliveries: %v", err)
	}
	if got := countDeliveriesForRule(aDeliveries, rule.ID); got != 1 {
		t.Fatalf("expected one A delivery for scoped rule, got %d in %#v", got, aDeliveries)
	}
	if got := countDeliveriesForRule(bDeliveries, rule.ID); got != 0 {
		t.Fatalf("expected no B deliveries from A rule, got %d in %#v", got, bDeliveries)
	}
}

func countDeliveriesForRule(deliveries []AlertDelivery, ruleID string) int {
	var count int
	for _, delivery := range deliveries {
		if delivery.AlertRuleID == ruleID {
			count++
		}
	}
	return count
}

// An environment's protection.hardening says which members it inherits from the application, so the
// console can tell an inherited outside_request from one the environment's row sets. The marker is
// metadata of the setting: the config the hosts download carries the value alone.
func TestMemoryStoreRollbackPolicyScopedToTargetPolicy(t *testing.T) {
	ctx := context.Background()
	now := func() time.Time { return time.Unix(1700000000, 0).UTC() }
	store := NewMemoryStoreWithSeed(now, MemorySeed{})

	appA, err := store.CreateApplication(ctx, "usr_admin", Application{Name: "App A"})
	if err != nil {
		t.Fatalf("create app A: %v", err)
	}
	appB, err := store.CreateApplication(ctx, "usr_admin", Application{Name: "App B"})
	if err != nil {
		t.Fatalf("create app B: %v", err)
	}
	envA, err := store.CreateEnvironment(ctx, "usr_admin", appA.ID, Environment{Name: "prod-a", Kind: "production"})
	if err != nil {
		t.Fatalf("create env A: %v", err)
	}
	envB, err := store.CreateEnvironment(ctx, "usr_admin", appB.ID, Environment{Name: "prod-b", Kind: "production"})
	if err != nil {
		t.Fatalf("create env B: %v", err)
	}

	sqlRule := []Rule{{
		Name:       "SQL",
		Hook:       "sql",
		Algorithm:  "sql_userinput",
		Action:     "block",
		Severity:   "high",
		Expression: `algorithm == "sql_userinput"`,
	}}

	policyA, err := store.CreatePolicy(ctx, "usr_admin", PolicySet{Name: "Policy A"})
	if err != nil {
		t.Fatalf("create policy A: %v", err)
	}
	policyA, err = store.AddPolicyVersion(ctx, "usr_admin", policyA.ID, sqlRule)
	if err != nil {
		t.Fatalf("add policy A v1: %v", err)
	}
	policyA, err = store.AddPolicyVersion(ctx, "usr_admin", policyA.ID, sqlRule)
	if err != nil {
		t.Fatalf("add policy A v2: %v", err)
	}
	if _, err := store.RolloutPolicy(ctx, "usr_admin", policyA.ID, PolicyRollout{Version: 2, CanaryPercent: 100, ApplicationID: appA.ID}); err != nil {
		t.Fatalf("rollout policy A v2: %v", err)
	}

	policyB, err := store.CreatePolicy(ctx, "usr_admin", PolicySet{Name: "Policy B"})
	if err != nil {
		t.Fatalf("create policy B: %v", err)
	}
	policyB, err = store.AddPolicyVersion(ctx, "usr_admin", policyB.ID, sqlRule)
	if err != nil {
		t.Fatalf("add policy B v1: %v", err)
	}
	if _, err := store.RolloutPolicy(ctx, "usr_admin", policyB.ID, PolicyRollout{Version: 1, CanaryPercent: 100, ApplicationID: appB.ID}); err != nil {
		t.Fatalf("rollout policy B v1: %v", err)
	}

	agentA, err := store.RegisterAgent(ctx, appA.ID, appA.Secret, Agent{EnvironmentID: envA.ID, Hostname: "host-a", Runtime: "java", Version: "1.0.0"})
	if err != nil {
		t.Fatalf("register agent A: %v", err)
	}
	agentB, err := store.RegisterAgent(ctx, appB.ID, appB.Secret, Agent{EnvironmentID: envB.ID, Hostname: "host-b", Runtime: "java", Version: "1.0.0"})
	if err != nil {
		t.Fatalf("register agent B: %v", err)
	}

	if _, err := store.RollbackPolicy(ctx, "usr_admin", policyA.ID); err != nil {
		t.Fatalf("rollback policy A: %v", err)
	}

	agents, err := store.ListAgents(ctx)
	if err != nil {
		t.Fatalf("list agents: %v", err)
	}
	byID := map[string]Agent{}
	for _, agent := range agents {
		byID[agent.ID] = agent
	}
	gotA, ok := byID[agentA.ID]
	if !ok {
		t.Fatalf("agent A not found in %#v", agents)
	}
	if gotA.PolicyID != policyA.ID || gotA.PolicyVersion != 1 {
		t.Fatalf("expected agent A on policy A v1, got policy=%s v%d", gotA.PolicyID, gotA.PolicyVersion)
	}

	gotB, ok := byID[agentB.ID]
	if !ok {
		t.Fatalf("agent B not found in %#v", agents)
	}
	if gotB.PolicyID != policyB.ID || gotB.PolicyVersion != 1 {
		t.Fatalf("expected agent B untouched on policy B v1, got policy=%s v%d", gotB.PolicyID, gotB.PolicyVersion)
	}
}

func TestMemoryStoreOrgWideRolloutRespectsAppAndEnvOverrides(t *testing.T) {
	ctx := context.Background()
	now := func() time.Time { return time.Unix(1700000000, 0).UTC() }
	store := NewMemoryStoreWithSeed(now, MemorySeed{})

	appDefault, err := store.CreateApplication(ctx, "usr_admin", Application{Name: "Org Inheriting App"})
	if err != nil {
		t.Fatalf("create inheriting app: %v", err)
	}
	envInherit, err := store.CreateEnvironment(ctx, "usr_admin", appDefault.ID, Environment{Name: "prod", Kind: "production"})
	if err != nil {
		t.Fatalf("create inheriting env: %v", err)
	}
	envPinned, err := store.CreateEnvironment(ctx, "usr_admin", appDefault.ID, Environment{Name: "canary", Kind: "staging"})
	if err != nil {
		t.Fatalf("create pinned env: %v", err)
	}

	appPinned, err := store.CreateApplication(ctx, "usr_admin", Application{Name: "App Override App"})
	if err != nil {
		t.Fatalf("create pinned app: %v", err)
	}
	envUnderPinnedApp, err := store.CreateEnvironment(ctx, "usr_admin", appPinned.ID, Environment{Name: "prod", Kind: "production"})
	if err != nil {
		t.Fatalf("create env under pinned app: %v", err)
	}

	sqlRule := []Rule{{
		Name:       "SQL",
		Hook:       "sql",
		Algorithm:  "sql_userinput",
		Action:     "block",
		Severity:   "high",
		Expression: `algorithm == "sql_userinput"`,
	}}

	makePolicy := func(name string) PolicySet {
		t.Helper()
		p, err := store.CreatePolicy(ctx, "usr_admin", PolicySet{Name: name})
		if err != nil {
			t.Fatalf("create policy %s: %v", name, err)
		}
		p, err = store.AddPolicyVersion(ctx, "usr_admin", p.ID, sqlRule)
		if err != nil {
			t.Fatalf("add version to %s: %v", name, err)
		}
		return p
	}

	orgPolicy := makePolicy("Org Default")
	appPolicy := makePolicy("App Override")
	envPolicy := makePolicy("Env Override")

	// Pin appPinned to appPolicy and envPinned to envPolicy.
	if _, err := store.RolloutPolicy(ctx, "usr_admin", appPolicy.ID, PolicyRollout{Version: 1, CanaryPercent: 100, ApplicationID: appPinned.ID}); err != nil {
		t.Fatalf("rollout app override: %v", err)
	}
	if _, err := store.RolloutPolicy(ctx, "usr_admin", envPolicy.ID, PolicyRollout{Version: 1, CanaryPercent: 100, EnvironmentID: envPinned.ID}); err != nil {
		t.Fatalf("rollout env override: %v", err)
	}

	agentInherit, err := store.RegisterAgent(ctx, appDefault.ID, appDefault.Secret, Agent{EnvironmentID: envInherit.ID, Hostname: "inherit", Runtime: "java", Version: "1.0.0"})
	if err != nil {
		t.Fatalf("register inheriting agent: %v", err)
	}
	agentEnvPinned, err := store.RegisterAgent(ctx, appDefault.ID, appDefault.Secret, Agent{EnvironmentID: envPinned.ID, Hostname: "env-pinned", Runtime: "java", Version: "1.0.0"})
	if err != nil {
		t.Fatalf("register env-pinned agent: %v", err)
	}
	agentAppPinned, err := store.RegisterAgent(ctx, appPinned.ID, appPinned.Secret, Agent{EnvironmentID: envUnderPinnedApp.ID, Hostname: "app-pinned", Runtime: "java", Version: "1.0.0"})
	if err != nil {
		t.Fatalf("register app-pinned agent: %v", err)
	}

	// Org-wide rollout must update agentInherit, while leaving app- and env-overridden agents untouched.
	if _, err := store.RolloutPolicy(ctx, "usr_admin", orgPolicy.ID, PolicyRollout{Version: 1, CanaryPercent: 100}); err != nil {
		t.Fatalf("rollout org policy: %v", err)
	}

	agents, err := store.ListAgents(ctx)
	if err != nil {
		t.Fatalf("list agents: %v", err)
	}
	byID := map[string]Agent{}
	for _, a := range agents {
		byID[a.ID] = a
	}
	if got := byID[agentInherit.ID]; got.PolicyID != orgPolicy.ID || got.PolicyVersion != 1 {
		t.Fatalf("expected inheriting agent on org policy v1, got %s v%d", got.PolicyID, got.PolicyVersion)
	}
	if got := byID[agentAppPinned.ID]; got.PolicyID != appPolicy.ID || got.PolicyVersion != 1 {
		t.Fatalf("expected app-overridden agent untouched on app policy v1, got %s v%d", got.PolicyID, got.PolicyVersion)
	}
	if got := byID[agentEnvPinned.ID]; got.PolicyID != envPolicy.ID || got.PolicyVersion != 1 {
		t.Fatalf("expected env-overridden agent untouched on env policy v1, got %s v%d", got.PolicyID, got.PolicyVersion)
	}
}
