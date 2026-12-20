package control

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/declarative"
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
		t.Fatalf("expected valid rule, got %#v", validation.Problems)
	}
}

func TestDefaultPolicyRulesCoverDefaultPolicyAlgorithms(t *testing.T) {
	catalog := SupportedPolicyAlgorithmCatalog()
	rules := DefaultPolicyRules()
	validation := ValidateRules(rules)
	if !validation.Valid {
		t.Fatalf("expected default rules to validate, got %#v", validation.Problems)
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

func TestValidateRulesLocatesEachProblem(t *testing.T) {
	validation := ValidateRules([]Rule{
		{Name: "Bad hook", Hook: "unknown", Action: "block", Expression: "message contains test"},
		{Name: "Bad regex", Hook: "command", Action: "block", Expression: "message matches ["},
		{Name: "Bad algorithm", Hook: "command", Algorithm: "sql_regex", Action: "block", Expression: "test"},
		{Name: "Unknown algorithm", Hook: "command", Algorithm: "nope", Action: "block", Expression: "test"},
		{Hook: "command", Action: "sometimes", Expression: "test"},
		{Name: "Bad predicate", Hook: "command", Type: "declarative", Action: "block", When: []declarative.Predicate{
			{Field: "arg", Op: "contains", Value: "curl"},
			{Field: "arg", Op: "matches", Value: "("},
		}},
		{Name: "Bad field", Hook: "command", Type: "declarative", Action: "block", When: []declarative.Predicate{{Field: "nope", Op: "contains", Value: "x"}}},
		{Name: "Bad operator", Hook: "command", Type: "declarative", Action: "block", When: []declarative.Predicate{{Field: "arg", Op: "near", Value: "x"}}},
		{Name: "Declarative ignore", Hook: "command", Type: "declarative", Action: "ignore", When: []declarative.Predicate{{Field: "arg", Op: "contains", Value: "x"}}},
	})
	want := []FieldError{
		{Path: "/rules/0/hook", Code: FieldInvalidFormat},
		{Path: "/rules/1/expression", Code: FieldInvalid},
		{Path: "/rules/2/algorithm", Code: FieldNotAllowed},
		{Path: "/rules/3/algorithm", Code: FieldInvalidFormat},
		{Path: "/rules/4/name", Code: FieldRequired},
		{Path: "/rules/4/action", Code: FieldInvalidFormat},
		{Path: "/rules/5/when/1/value", Code: FieldInvalidFormat},
		{Path: "/rules/6/when/0/field", Code: FieldInvalidFormat},
		{Path: "/rules/7/when/0/op", Code: FieldInvalidFormat},
		{Path: "/rules/8/action", Code: FieldNotAllowed},
	}
	if validation.Valid || len(validation.Problems) != len(want) {
		t.Fatalf("problems = %#v, want %d", validation.Problems, len(want))
	}
	for i, problem := range validation.Problems {
		if problem.Path != want[i].Path || problem.Code != want[i].Code || problem.Message == "" {
			t.Fatalf("problem %d = %#v, want %s %s", i, problem, want[i].Path, want[i].Code)
		}
		if strings.Contains(problem.Message, "error parsing regexp") {
			t.Fatalf("problem %d leaks the regexp library's text: %q", i, problem.Message)
		}
	}
}

func TestValidateRulesBoundsTheList(t *testing.T) {
	rule := Rule{Name: "Log", Hook: "command", Action: "log", Expression: "message contains x"}
	for _, tc := range []struct {
		name  string
		rules []Rule
		code  string
	}{
		{"empty", nil, FieldTooShort},
		{"over 500 rules", slices.Repeat([]Rule{rule}, MaxRulesPerVersion+1), FieldTooLong},
		{"over 512 KiB", []Rule{{Name: "Big", Hook: "command", Action: "log", Expression: "message contains x", Description: strings.Repeat("x", MaxEncodedRulesBytes)}}, FieldTooLong},
		// 255,000 backslashes encode to 510,000 bytes, under the length budget, and cost twice that in the control file.
		{"over the control file budget as escaped", []Rule{{Name: "Big", Hook: "command", Action: "log", Expression: "message contains x", Description: strings.Repeat(`\`, 255_000)}}, FieldTooLong},
	} {
		validation := ValidateRules(tc.rules)
		if validation.Valid || len(validation.Problems) != 1 || validation.Problems[0].Path != "/rules" || validation.Problems[0].Code != tc.code {
			t.Fatalf("%s: %#v", tc.name, validation)
		}
	}
	repeated := ValidateRules([]Rule{{ID: "rul_a", Name: "A", Hook: "command", Action: "log", Expression: "x"}, {ID: "rul_a", Name: "B", Hook: "command", Action: "log", Expression: "y"}})
	if repeated.Valid || repeated.Problems[0].Path != "/rules/1/id" || repeated.Problems[0].Code != FieldConflict {
		t.Fatalf("repeated id: %#v", repeated)
	}
}

func TestEscapedRulesBytesCountsEachQuoteAndBackslashTwice(t *testing.T) {
	for _, tc := range []struct {
		encoded string
		want    int
	}{{``, 0}, {`abc`, 3}, {`"`, 2}, {`\`, 2}, {`{"a":"b\"c"}`, 18}} {
		if got := EscapedRulesBytes([]byte(tc.encoded)); got != tc.want {
			t.Errorf("%q costs %d bytes in the control file, want %d", tc.encoded, got, tc.want)
		}
	}
}

func TestMintedRuleIDsFollowContentSoResubmittingMatches(t *testing.T) {
	rules := NormalizeRules([]Rule{{Name: " Log ", Hook: "command", Action: "log", Expression: "x"}, {ID: "rul_kept", Name: "Kept", Hook: "command", Action: "log", Expression: "y"}})
	first, again := MintRuleIDs("pol_a", rules), MintRuleIDs("pol_a", rules)
	if first[0].ID == "" || first[0].ID != again[0].ID || first[1].ID != "rul_kept" {
		t.Fatalf("minted %#v then %#v", first, again)
	}
	if RulesDigest(first) != RulesDigest(MintRuleIDs("pol_a", NormalizeRules(first))) {
		t.Fatal("resubmitting stored rules with their ids does not match their digest")
	}
	if other := MintRuleIDs("pol_b", rules); other[0].ID == first[0].ID {
		t.Fatal("two policies minted the same id for a rule")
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
	store := must(NewMemoryStoreWithSeed(now, MemorySeed{
		AdminEmail:    "admin@example.test",
		AdminPassword: "change-me-admin",
		AdminName:     "Default Admin",
	}))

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

	session, _, err := store.Login(ctx, admin.Email, "change-me-admin")
	if err != nil {
		t.Fatalf("sign in: %v", err)
	}
	created, err := store.CreateUser(ctx, Actor{UserID: session.UserID, SessionToken: session.Token}, NewUser{
		Email:    "analyst@example.test",
		Name:     "Analyst",
		Password: "change-me-analyst",
		Roles:    []Role{RoleViewer},
		Access:   UserAccess{Mode: AccessAll},
	})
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
	store := must(NewMemoryStoreWithSeed(now, MemorySeed{}))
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
		Target:        "https://hooks.example.test/secops",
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
// must is value, or panics with err: for constructors whose input a test
// knows to be valid.
func must[T any](value T, err error) T {
	if err != nil {
		panic(err)
	}
	return value
}
