package control

import (
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestStoredConditionsParseIntoAPIConditionsAndBack(t *testing.T) {
	for _, tc := range []struct {
		stored string
		want   []AlertCondition
		again  string // the stored form written back; empty when unchanged
	}{
		{stored: "true", want: nil},
		{stored: "", want: nil, again: "true"},
		{stored: "TRUE", want: nil, again: "true"},
		{stored: "severity == critical", want: []AlertCondition{{"severity", "equals", "critical"}}},
		{stored: "hook != sql && algorithm contains jndi", want: []AlertCondition{{"hook", "not_equals", "sql"}, {"algorithm", "contains", "jndi"}}},
		{stored: "severity at_least high && hook matches ^(sql|command)$", want: []AlertCondition{{"severity", "at_least", "high"}, {"hook", "matches", "^(sql|command)$"}}},
		// Older spellings read as today's.
		{stored: "event_type == crash", want: []AlertCondition{{"type", "equals", "crash"}}, again: "type == crash"},
		{stored: "event.hook prefix sq", want: []AlertCondition{{"hook", "starts_with", "sq"}}, again: "hook starts_with sq"},
		{stored: `algorithm == "sql_derby_code_execution"`, want: []AlertCondition{{"algorithm", "equals", "sql_derby_code_execution"}}, again: "algorithm == sql_derby_code_execution"},
		{stored: "severity==high&&type!=hook", want: []AlertCondition{{"severity", "equals", "high"}, {"type", "not_equals", "hook"}}, again: "severity == high && type != hook"},
	} {
		got, err := ParseAlertConditions(tc.stored)
		if err != nil {
			t.Fatalf("%q: %v", tc.stored, err)
		}
		if !reflect.DeepEqual(got, tc.want) && !(len(got) == 0 && len(tc.want) == 0) {
			t.Errorf("%q: expected %v, got %v", tc.stored, tc.want, got)
		}
		again := tc.again
		if again == "" {
			again = tc.stored
		}
		if written := FormatAlertConditions(got); written != again {
			t.Errorf("%q: expected the stored form %q, got %q", tc.stored, again, written)
		}
	}
}

func TestStoredConditionsThatCannotBeReadNeverFire(t *testing.T) {
	event := SecurityEvent{Type: "attack", Severity: "critical", Hook: "sql"}
	for stored, wantMessage := range map[string]string{
		"nonsense":                 "Condition 1 is not written as field, operator and value.",
		"severity == critical &&":  "Condition 2 is not written as field, operator and value.",
		"colour == red":            `Condition 1 names the unknown field "colour".`,
		"hook matches (":           "Condition 1 has a value that must be a valid regular expression (missing closing ))",
		"hook at_least high":       "Condition 1 has a value that at_least applies to the severity field only.",
		"severity at_least urgent": "Condition 1 has a value that must be critical, high, medium, low or info.",
	} {
		if _, err := ParseAlertConditions(stored); err == nil || !strings.HasPrefix(err.Error(), strings.TrimSuffix(wantMessage, ".")) {
			t.Errorf("%q: expected %q, got %v", stored, wantMessage, err)
		}
		if MatchAlertRule(AlertRule{Enabled: true, EventType: "attack", Condition: stored}, event) {
			t.Errorf("%q: a rule whose condition cannot be read must not fire", stored)
		}
	}
	// Even when the readable clauses would all hold.
	if MatchAlertRule(AlertRule{Enabled: true, EventType: "attack", Condition: "severity == critical && colour == red"}, event) {
		t.Error("one unreadable clause stops the whole rule")
	}
}

func TestAlertConditionsMatchEvents(t *testing.T) {
	event := SecurityEvent{Type: "attack", Severity: "High", Hook: "SQL_exec", Algorithm: "sql_derby_code_execution"}
	for _, tc := range []struct {
		condition string
		want      bool
	}{
		{"true", true},
		{"severity == high", true},
		{"severity != high", false},
		{"severity contains IG", true},
		{"severity not_contains low", true},
		{"severity not_contains hig", false},
		// These three read as "contains" before the operator fix.
		{"hook starts_with sql", true},
		{"hook starts_with exec", false},
		{"hook ends_with EXEC", true},
		{"hook ends_with sql", false},
		{"hook prefix sql_", true},
		{"type == attack && hook contains exec", true},
		{"type == attack && hook contains nothing", false},
		{"hook matches ^SQL_", true},
		{"hook matches ^sql_", false}, // regular expressions are case-sensitive
		{"severity at_least critical", false},
		{"severity at_least high", true},
		{"severity at_least low", true},
		{"algorithm starts_with sql_derby", true},
		{"algorithm ends_with execution", true},
		{"algorithm ends_with derby", false},
		{"algorithm not_contains jdbc", true},
		{"algorithm not_contains derby", false},
		{"algorithm contains DERBY", true},
	} {
		rule := AlertRule{Enabled: true, EventType: "attack", Condition: tc.condition}
		if got := MatchAlertRule(rule, event); got != tc.want {
			t.Errorf("%q: expected %v, got %v", tc.condition, tc.want, got)
		}
	}
	if MatchAlertRule(AlertRule{Enabled: true, EventType: "attack", Condition: "severity at_least info"}, SecurityEvent{Type: "attack", Severity: "unknown"}) {
		t.Error("an event with a severity outside the scale is at least nothing")
	}
	if MatchAlertRule(AlertRule{Enabled: true, EventType: "crash", Condition: "true"}, event) {
		t.Error("the event type still has to match")
	}
	deleted := time.Now()
	if MatchAlertRule(AlertRule{Enabled: true, EventType: "attack", Condition: "true", DeletedAt: &deleted}, event) {
		t.Error("a deleted rule must not fire")
	}
}

func TestSubmittedConditionsAreCheckedAgainstTheContract(t *testing.T) {
	text, problems := CompileAlertConditions([]AlertCondition{{"hook", "equals", "sql"}, {"severity", "at_least", "high"}})
	if len(problems) != 0 || text != "hook == sql && severity at_least high" {
		t.Fatalf("valid conditions: %q %v", text, problems)
	}
	if text, problems := CompileAlertConditions(nil); len(problems) != 0 || text != "true" {
		t.Fatalf("no conditions match every event: %q %v", text, problems)
	}
	long := strings.Repeat("a", MaxAlertConditionValue+1)
	for name, tc := range map[string]struct {
		condition AlertCondition
		path      string
		code      string
	}{
		"unknown field":         {AlertCondition{"colour", "equals", "red"}, "/conditions/1/field", FieldInvalidFormat},
		"api name of operator":  {AlertCondition{"hook", "==", "sql"}, "/conditions/1/operator", FieldInvalidFormat},
		"empty value":           {AlertCondition{"hook", "equals", ""}, "/conditions/1/value", FieldRequired},
		"conjunction in value":  {AlertCondition{"hook", "equals", "a && b"}, "/conditions/1/value", FieldInvalidFormat},
		"line break":            {AlertCondition{"hook", "equals", "a\nb"}, "/conditions/1/value", FieldInvalidFormat},
		"too long":              {AlertCondition{"hook", "equals", long}, "/conditions/1/value", FieldTooLong},
		"bad regular expr":      {AlertCondition{"hook", "matches", "(sql"}, "/conditions/1/value", FieldInvalidFormat},
		"at_least on hook":      {AlertCondition{"hook", "at_least", "high"}, "/conditions/1/operator", FieldNotAllowed},
		"at_least bad severity": {AlertCondition{"severity", "at_least", "urgent"}, "/conditions/1/value", FieldInvalidFormat},
	} {
		_, problems := CompileAlertConditions([]AlertCondition{{"hook", "equals", "sql"}, tc.condition})
		if len(problems) != 1 || problems[0].Path != tc.path || problems[0].Code != tc.code {
			t.Errorf("%s: expected %s %s, got %v", name, tc.path, tc.code, problems)
		}
	}
	tooMany := make([]AlertCondition, MaxAlertConditions+1)
	for i := range tooMany {
		tooMany[i] = AlertCondition{"hook", "equals", "sql"}
	}
	if _, problems := CompileAlertConditions(tooMany); len(problems) != 1 || problems[0].Path != "/conditions" || problems[0].Code != FieldTooLong {
		t.Errorf("more conditions than the contract allows: %v", problems)
	}
}

// Every value the contract allows is stored and read back as it was written,
// quotes and surrounding whitespace included, and matches as written.
func TestSubmittedConditionValuesRoundTripLosslessly(t *testing.T) {
	for _, value := range []string{
		`a"b'c==d`, " sql", "sql ", "  sql  ", `"sql"`, `'sql'`, `"`, `""`, `'`, `"sql`, `sql"`, `\`, `\"`, `"\"`, `a\b`, `C:\dir\`, `\"x\"`,
		"\u00a0sql", `"a" "b"`, " ", `\d+"`, `'"`, "\u3000全角\u3000",
	} {
		for _, operator := range []string{AlertOpEquals, AlertOpContains, AlertOpStartsWith} {
			condition := AlertCondition{AlertFieldHook, operator, value}
			text, problems := CompileAlertConditions([]AlertCondition{{AlertFieldType, AlertOpEquals, "attack"}, condition})
			parsed, err := ParseAlertConditions(text)
			if len(problems) != 0 || err != nil || len(parsed) != 2 || parsed[1] != condition {
				t.Errorf("round trip of %q (%s): stored %q, problems %v, read back %v %v", value, operator, text, problems, parsed, err)
			}
			again, _ := CompileAlertConditions(parsed)
			if again != text {
				t.Errorf("%q is not stable: %q then %q", value, text, again)
			}
		}
	}
	rule := AlertRule{Enabled: true, EventType: "attack"}
	rule.Condition, _ = CompileAlertConditions([]AlertCondition{{AlertFieldHook, AlertOpContains, " sql"}})
	if !MatchAlertRule(rule, SecurityEvent{Type: "attack", Hook: "raw sql"}) || MatchAlertRule(rule, SecurityEvent{Type: "attack", Hook: "rawsql"}) {
		t.Errorf("the leading space is part of the value: %q", rule.Condition)
	}
	rule.Condition, _ = CompileAlertConditions([]AlertCondition{{AlertFieldHook, AlertOpMatches, `x"$`}})
	if !MatchAlertRule(rule, SecurityEvent{Type: "attack", Hook: `ax"`}) || MatchAlertRule(rule, SecurityEvent{Type: "attack", Hook: "ax"}) {
		t.Errorf("a regular expression may end with a quote: %q", rule.Condition)
	}
}

// Rules stored before values could keep their quotes and spaces read as they
// always did: the legacy reader dropped the quotes and spaces around a value.
// The one difference is a value in double quotes whose only quotes and
// backslashes are escaped: that is how a value with spaces at its ends is
// stored now, so its spaces are part of the value.
func TestLegacyStoredValuesReadAsBefore(t *testing.T) {
	for stored, want := range map[string]string{
		`hook == sql`:        "sql",
		`hook == "sql"`:      "sql",
		`hook == 'sql'`:      "sql",
		`hook ==   sql   `:   "sql",
		`hook == " sql "`:    " sql ",
		`hook == "a\"b"`:     `a"b`,
		`hook == "a\\b"`:     `a\b`,
		`hook == "a"b"`:      `a"b`,
		`hook == ""sql""`:    "sql",
		`hook matches "\d+"`: `\d+`,
		`hook matches \d+`:   `\d+`,
		`hook == "C:\dir"`:   `C:\dir`,
		`hook == "a\"`:       `a\`,
		`hook == 'a" `:       `a`,
	} {
		parsed, err := ParseAlertConditions(stored)
		if err != nil || len(parsed) != 1 || parsed[0].Value != want {
			t.Errorf("%s: expected %q, got %v %v", stored, want, parsed, err)
		}
	}
}

func TestAlertRulesAreCheckedAtOnce(t *testing.T) {
	_, err := PrepareAlertRule(AlertRule{Name: " ", EventType: "audit", Severity: "urgent", Condition: "colour == red", Target: "webhook://ops", Description: strings.Repeat("d", 501)}, time.Now())
	var validation ValidationError
	if !errors.As(err, &validation) || !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected a validation error, got %v", err)
	}
	got := map[string]string{}
	for _, field := range validation.Fields {
		got[field.Path] = field.Code
	}
	want := map[string]string{"/name": FieldRequired, "/description": FieldTooLong, "/event_type": FieldInvalidFormat, "/severity": FieldInvalidFormat, "/conditions": FieldInvalidFormat, "/target": FieldInvalidFormat}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("expected %v, got %v", want, got)
	}
	for _, target := range []string{"", "ops", "ftp://hooks.example.test", "https://", "https://user:pass@hooks.example.test/a", "mailto:ops@example.test", "http://hooks.example.test/\x7f"} {
		if _, err := PrepareAlertRule(AlertRule{Name: "n", EventType: "attack", Severity: "low", Target: target}, time.Now()); !errors.Is(err, ErrInvalid) {
			t.Errorf("target %q must be refused, got %v", target, err)
		}
	}
	for _, target := range []string{"https://hooks.example.test/a?token=x", "HTTP://hooks.example.test", "http://10.0.0.1:8080/hook"} {
		if _, err := PrepareAlertRule(AlertRule{Name: "n", EventType: "attack", Severity: "low", Target: target}, time.Now()); err != nil {
			t.Errorf("target %q must be accepted, got %v", target, err)
		}
	}
}

// A rule saved before conditions and targets were validated stays editable:
// members a patch leaves out are not checked again.
func TestPatchingALegacyRuleKeepsWhatItDoesNotChange(t *testing.T) {
	legacy := AlertRule{ID: "alr_old", Name: "Old", Enabled: true, EventType: "attack", Severity: "high", Condition: "colour == red", Target: "security-operations"}
	name := "Renamed"
	got, err := ApplyAlertRulePatch(legacy, AlertRulePatch{Name: &name}, time.Now())
	if err != nil || got.Name != name || got.Condition != legacy.Condition || got.Target != legacy.Target {
		t.Fatalf("expected the legacy condition and target to stay: %#v %v", got, err)
	}
	valid := "hook == sql"
	if got, err = ApplyAlertRulePatch(legacy, AlertRulePatch{Condition: &valid}, time.Now()); err != nil || got.Condition != valid {
		t.Fatalf("saving conditions again repairs the rule: %#v %v", got, err)
	}
	target := "security-operations"
	if _, err = ApplyAlertRulePatch(legacy, AlertRulePatch{Target: &target}, time.Now()); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a submitted target is checked: %v", err)
	}
}
