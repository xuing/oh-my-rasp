package control

import (
	"slices"
	"testing"
)

// A rule's text is kept as written: whitespace in an expression changes what
// it matches, so neither the server nor the console trims it.
func TestRuleTextIsKeptAsWritten(t *testing.T) {
	rule := Rule{Name: " SQL ", Hook: "sql", Algorithm: "sql_userinput", Expression: " ' OR ", Description: " d "}
	got := NormalizeRules([]Rule{rule})[0]
	if got.Name != rule.Name || got.Expression != rule.Expression || got.Description != rule.Description {
		t.Fatalf("normalized %+v, want the text of %+v", got, rule)
	}
}

func TestAnEmptyTagIsRefusedWhereItIs(t *testing.T) {
	rule := Rule{Name: "SQL", Hook: "sql", Algorithm: "sql_userinput", Expression: "' OR", Tags: []string{"kept", " "}}
	problems := ValidateRule(rule, "/rules/0")
	if !slices.ContainsFunc(problems, func(problem FieldError) bool {
		return problem.Path == "/rules/0/tags/1" && problem.Code == FieldRequired
	}) {
		t.Fatalf("problems %+v, want /rules/0/tags/1 required", problems)
	}
	if slices.ContainsFunc(problems, func(problem FieldError) bool { return problem.Path == "/rules/0/tags/0" }) {
		t.Fatalf("problems %+v name the tag that has text", problems)
	}
}
