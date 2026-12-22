package control

import (
	"slices"
	"strings"
	"testing"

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

// A rule whose expression excludes the hook or algorithm the rule names can
// never match, whatever the request.
func TestValidateRulesRefusesARuleThatCanNeverMatch(t *testing.T) {
	const own, other = "sql_userinput", "sql_policy"
	for _, tc := range []struct {
		name       string
		algorithm  string
		expression string
		refused    bool
	}{
		{"no expression", own, "", false},
		{"its own algorithm", own, `algorithm == "sql_userinput"`, false},
		{"its own algorithm by an alias of the event field", own, `event.algorithm == "sql_userinput" && message contains x`, false},
		{"another algorithm", own, `algorithm == "sql_policy"`, true},
		{"not its own algorithm", own, `algorithm != "sql_userinput"`, true},
		{"not another algorithm", own, `algorithm != "sql_policy"`, false},
		{"another algorithm after a condition", own, `message contains x && algorithm == "sql_policy"`, true},
		{"another hook", own, `event.hook == "command"`, true},
		{"any algorithm of its hook", "", `algorithm == "sql_policy"`, false},
		{"an algorithm of another hook", "", `algorithm == "command_reflect"`, true},
		{"nothing to match by", "", "", true},
	} {
		validation := ValidateRules([]Rule{{Name: "Rule", Hook: "sql", Algorithm: tc.algorithm, Action: "block", Expression: tc.expression}})
		if validation.Valid == tc.refused {
			t.Errorf("%s: problems %#v, want refused %v", tc.name, validation.Problems, tc.refused)
		}
		if tc.refused && (len(validation.Problems) != 1 || validation.Problems[0].Path != "/rules/0/expression") {
			t.Errorf("%s: problems %#v, want one at the expression", tc.name, validation.Problems)
		}
	}
	if CanonicalAlgorithm(other) != other {
		t.Fatalf("%s is no longer an algorithm: choose another for this test", other)
	}
}

// A test of a rule answers with everything the rule asks, those after the
// first failure included.
func TestTestRuleReportsEveryCheck(t *testing.T) {
	rule := Rule{Name: "Rule", Hook: "sql", Algorithm: "sql_userinput", Action: "block", Expression: `message contains "union" && severity == "high"`}
	event := SecurityEvent{Hook: "sql", Algorithm: "sql_policy", Message: "UNION select", Severity: "low"}
	result := TestRule(rule, event)
	want := []RuleCheck{
		{Path: "/hook", Expected: "sql", Actual: "sql", Matched: true},
		{Path: "/algorithm", Expected: "sql_userinput", Actual: "sql_policy", Matched: false},
		{Path: "/expression", Expected: `message contains "union"`, Actual: "UNION select", Matched: true},
		{Path: "/expression", Expected: `severity == "high"`, Actual: "low", Matched: false},
	}
	if result.Matched || !slices.Equal(result.Checks, want) {
		t.Fatalf("checks = %#v, want %#v", result.Checks, want)
	}
	event.Algorithm, event.Severity = "", "high"
	if result = TestRule(rule, event); !result.Matched || result.Checks[1].Actual != "" || !result.Checks[1].Matched {
		t.Fatalf("an event that does not name its algorithm is taken to be of the rule's: %#v", result)
	}

	custom := Rule{Name: "Rule", Hook: "request", Type: "declarative", Action: "block", Expression: `request.method == "POST"`,
		When: []declarative.Predicate{{Field: "request.uri", Op: "starts_with", Value: "/api"}, {Field: "request.header.x-token", Op: "contains", Value: "a"}}}
	result = TestRule(custom, SecurityEvent{Hook: "request", Attributes: map[string]any{"request.method": "GET", "request.uri": "/api/users"}})
	want = []RuleCheck{
		{Path: "/hook", Expected: "request", Actual: "request", Matched: true},
		{Path: "/expression", Expected: `request.method == "POST"`, Actual: "GET", Matched: false},
		{Path: "/when/0", Expected: `request.uri starts_with "/api"`, Actual: "/api/users", Matched: true},
		{Path: "/when/1", Expected: `request.header.x-token contains "a"`, Matched: false},
	}
	if result.Matched || !slices.Equal(result.Checks, want) {
		t.Fatalf("checks = %#v, want %#v", result.Checks, want)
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
