package control

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/ohmyrasp/control-plane/internal/declarative"
)

func TestRuleChoosesAViewOfTheRequestURI(t *testing.T) {
	rule := Rule{Name: "Reports", Type: "declarative", Hook: "request", Action: "block",
		When: []declarative.Predicate{{Field: "request.uri", Op: "equals", Value: "/reports/review-only"}}}
	for _, source := range []string{"", "wrapper", "container"} {
		rule.URISource = source
		if validation := ValidateRules([]Rule{rule}); !validation.Valid {
			t.Errorf("%q: %#v", source, validation.Problems)
		}
	}
	builtin := Rule{Name: "SQL", Type: "builtin", Hook: "sql", Algorithm: "sql_userinput", Action: "block", URISource: "container"}
	rule.URISource = "other"
	for code, refused := range map[string]Rule{FieldInvalid: rule, FieldNotAllowed: builtin} {
		validation := ValidateRules([]Rule{refused})
		if len(validation.Problems) != 1 || validation.Problems[0].Path != "/rules/0/uriSource" || validation.Problems[0].Code != code {
			t.Errorf("%s %q: %#v", refused.Type, refused.URISource, validation.Problems)
		}
	}
}

// A rule stored before the choice existed keeps its encoding, so the version
// that holds it is still found by its digest and agents pull what they did.
func TestRuleWithoutAURISourceKeepsItsEncoding(t *testing.T) {
	const stored = `{"type":"declarative","when":[{"field":"request.uri","op":"equals","value":"/a"}],"id":"rul_a","name":"A","hook":"request","algorithm":"","action":"log","severity":"low","expression":"","tags":[],"description":""}`
	var rule Rule
	if err := json.Unmarshal([]byte(stored), &rule); err != nil {
		t.Fatal(err)
	}
	if encoded, err := json.Marshal(NormalizeRules([]Rule{rule})[0]); err != nil || string(encoded) != stored {
		t.Fatalf("got %s (%v), want %s", encoded, err, stored)
	}
}

// A rule test never reads one view of the URI for another: it says what the
// event did not record, on the check and, when nothing else fails, on the
// whole answer.
func TestTestRuleSaysWhichURIWasNotObserved(t *testing.T) {
	const missing = "container URI was not observed"
	rule := Rule{Name: "Reports", Type: "declarative", Hook: "request", Action: "block", URISource: "container",
		Expression: `request.uri == "/reports"`}
	wrapperOnly := SecurityEvent{Hook: "request", Attributes: map[string]any{"request.uri": "/reports", "path": "/reports"}}
	result := TestRule(rule, wrapperOnly)
	want := []RuleCheck{
		{Path: "/hook", Expected: "request", Actual: "request", Matched: true},
		{Path: "/expression", Expected: `request.uri == "/reports"`, Unobserved: missing},
	}
	if result.Matched || result.Unobserved != missing || !slices.Equal(result.Checks, want) {
		t.Fatalf("container view of an event without it: %#v", result)
	}
	wrapperOnly.Hook = "sql"
	if result = TestRule(rule, wrapperOnly); result.Matched || result.Unobserved != "" || result.Checks[1].Unobserved != missing {
		t.Fatalf("another check fails, so the event does decide it: %#v", result)
	}

	both := SecurityEvent{Hook: "request", Attributes: map[string]any{
		"detail.uri_source": "wrapper", "detail.container_uri": "/named", "detail.request_uri": "/reports"}}
	if result = TestRule(rule, both); result.Matched || result.Unobserved != "" || result.Checks[1].Actual != "/named" {
		t.Fatalf("container view: %#v", result)
	}
	rule.URISource = ""
	if result = TestRule(rule, both); !result.Matched || result.Checks[1].Actual != "/reports" {
		t.Fatalf("application view: %#v", result)
	}
}
