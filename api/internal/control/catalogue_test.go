package control

import (
	"encoding/json"
	"testing"
	"time"
)

func TestEveryAlgorithmCanBeNamedInAPolicy(t *testing.T) {
	for _, algorithm := range Algorithms {
		rule := Rule{Name: algorithm.Title, Hook: algorithm.Hook, Algorithm: algorithm.ID, Action: "block"}
		if validation := ValidateRules([]Rule{rule}); !validation.Valid {
			t.Errorf("%s: %#v", algorithm.ID, validation.Problems)
		}
	}
	for _, tc := range []struct{ hook, algorithm, problem string }{
		{"sql", "write_elsewhere", "/rules/0/algorithm"},
		{"writefile", "writefile_nonexistent", "/rules/0/algorithm"},
		{"process", "process_match", "/rules/0/hook"},
		{"jndi", "sql_userinput", "/rules/0/algorithm"},
		// A hook that only stored policies know, beside a rule that never had it and beside none.
		{"include", "sql_userinput", "/rules/0/hook"},
		{"include", "", "/rules/0/hook"},
	} {
		validation := ValidateRules([]Rule{{Name: "Rule", Hook: tc.hook, Algorithm: tc.algorithm, Action: "block", Expression: "message contains x"}})
		if len(validation.Problems) != 1 || validation.Problems[0].Path != tc.problem {
			t.Errorf("(%s, %s): problems %#v, want one at %s", tc.hook, tc.algorithm, validation.Problems, tc.problem)
		}
	}
}

// Policies name the rules as they were called when the policy was stored,
// with the hook they had then. They stay valid and decide about the rule that
// covers the same attack now.
func TestStoredPolicyWithOldNamesKeepsWorking(t *testing.T) {
	const stored = `[
		{"id": "a", "name": "JNDI", "hook": "jndi", "algorithm": "jndi_disable_all", "action": "log"},
		{"id": "b", "name": "XXE", "hook": "xxe", "action": "log", "expression": "algorithm == \"xxe_file\""},
		{"id": "c", "name": "Script", "hook": "writefile", "algorithm": "java8_file_script_write", "action": "ignore"},
		{"id": "d", "name": "Page state", "hook": "request", "algorithm": "java17_request_serialized_client_state", "action": "block", "expression": "event.algorithm == \"request_serialized_client_state\""},
		{"id": "e", "name": "SQL error", "hook": "sql_exception", "algorithm": "sql_exception", "action": "log"}
	]`
	var rules []Rule
	if err := json.Unmarshal([]byte(stored), &rules); err != nil {
		t.Fatal(err)
	}
	if validation := ValidateRules(rules); !validation.Valid {
		t.Fatalf("a stored policy must stay valid: %#v", validation.Problems)
	}
	now := []string{"load_code", "read_private", "write_runnable", "create_type", "query_grammar"}
	for i, rule := range rules {
		for j, algorithm := range now {
			result := TestRule(rule, SecurityEvent{Type: "attack", Hook: AlgorithmHook(algorithm), Algorithm: algorithm})
			if result.Matched != (i == j) {
				t.Errorf("%s against %s: %#v", rule.Name, algorithm, result)
			}
		}
	}
}

// Released agents report the old IDs and go on running, so old and new names
// meet in both directions: in policies, in alert rules and in their patterns.
func TestOldAndNewNamesOfARuleAreOne(t *testing.T) {
	event := func(algorithm string) SecurityEvent {
		return SecurityEvent{Type: "attack", Hook: "writefile", Algorithm: algorithm, Severity: "high", Message: "write"}
	}
	for _, tc := range []struct {
		expression, algorithm string
		want                  bool
	}{
		{`algorithm == "java8_file_script_write"`, "write_runnable", true},
		{`event.algorithm == "write_runnable"`, "java8_file_script_write", true},
		{`algorithm != "java8_file_script_write"`, "write_runnable", false},
		{`algorithm != "java8_file_script_write"`, "write_elsewhere", true},
		{`algorithm contains "write_runnable"`, "java8_file_script_write", true},
		{`event.algorithm contains "java8_file_script_write"`, "write_runnable", true},
		{`algorithm matches "^write_run"`, "java8_file_script_write", true},
		{`algorithm matches "^java8_"`, "java8_file_script_write", true},
		{`algorithm matches "^java8_"`, "write_runnable", false},
	} {
		rule := Rule{Name: "Rule", Hook: "writefile", Action: "block", Expression: tc.expression}
		if got := TestRule(rule, event(tc.algorithm)); got.Matched != tc.want {
			t.Errorf("policy %s against %s: %#v", tc.expression, tc.algorithm, got)
		}
		alert := AlertRule{Enabled: true, EventType: "attack", Condition: tc.expression}
		if got := MatchAlertRule(alert, event(tc.algorithm)); got != tc.want {
			t.Errorf("alert %s against %s: %v", tc.expression, tc.algorithm, got)
		}
	}
}

func TestCanonicalAlgorithmHandlesAsciiWhitespaceAndUnknownIDs(t *testing.T) {
	for id, want := range map[string]string{
		"":                            "",
		"  \t\n  ":                    "",
		"  DELETEFILE_USERINPUT \r\n": "write_elsewhere",
		"  Custom_Rule  ":             "custom_rule",
		// The Kelvin sign must not fold to k, as in the agent's RuleIds.asciiLowerTrim.
		"\u212Aey": "\u212Aey",
	} {
		if got := CanonicalAlgorithm(id); got != want {
			t.Errorf("%q: got %q, want %q", id, got, want)
		}
	}
	if got := AlgorithmHook("custom_rule"); got != "" {
		t.Errorf("an unknown ID has no hook, got %q", got)
	}
}

// An alert rule reads the severity ingest stored, as the lists do: a reported
// fatal is critical, and an unknown, padded or mixed-case one is read once,
// the same way.
func TestAlertRulesReadSeverityLikeTheLists(t *testing.T) {
	rule := func(condition string) AlertRule {
		return AlertRule{Enabled: true, EventType: "attack", Condition: condition}
	}
	for _, tc := range []struct {
		reported, condition string
		want                bool
	}{
		{"fatal", `severity == "critical"`, true},
		{"FATAL", `event.severity == "critical"`, true},
		{"critical", `severity == "critical"`, true},
		{"fatal", `severity != "critical"`, false},
		{"warning", `severity == "medium"`, true},
		{"warning", `severity == "warning"`, false},
		{"weird", `severity == "unknown"`, true},
		{"", `severity == "unknown"`, true},
		{"fatal", `severity == "high"`, false},
		{"\tFATAL\t", `severity == "critical"`, true},
		{"\u00a0high\u2003", `severity == "high"`, true},
	} {
		event, err := IngestedEvent(SecurityEvent{Type: "attack", Severity: tc.reported}, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		got := MatchAlertRule(rule(tc.condition), event)
		if got != tc.want {
			t.Errorf("severity %q against %s: expected %v, got %v", tc.reported, tc.condition, tc.want, got)
		}
	}
}
