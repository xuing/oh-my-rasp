package httpapi

import (
	"encoding/json"
	"testing"

	"github.com/ohmyrasp/control-plane/internal/control"
)

// A stored declarative rule reaches the agent policy document with its type,
// predicates and outside_request flag, and simulates as the agent evaluates it.
func TestDeclarativeRuleReachesTheAgentPolicyDocument(t *testing.T) {
	const stored = `{"name":"report label","hook":"request","type":"declarative","action":"log","outside_request":false,"when":[{"field":"request.param.label","op":"equals","value":"reports"}],"expression":"arg.contains == \"sample\""}`
	var loaded control.Rule
	if err := json.Unmarshal([]byte(stored), &loaded); err != nil {
		t.Fatal(err)
	}
	if validated := control.ValidateRules([]control.Rule{loaded}); !validated.Valid {
		t.Fatal(validated.Problems)
	}
	response := openAPIRules([]control.Rule{loaded})[0]
	if response.Type == nil || *response.Type != "declarative" || response.When == nil || len(*response.When) != 1 || response.OutsideRequest == nil || *response.OutsideRequest {
		t.Fatalf("lost predicate or rule metadata: %+v", response)
	}
	event := control.SecurityEvent{Hook: "request", Attributes: map[string]any{"payload": "sample", "request.param.label": "reports"}}
	if !control.TestRule(loaded, event).Matched {
		t.Fatal("matching sample rejected")
	}
	delete(event.Attributes, "request.param.label")
	if control.TestRule(loaded, event).Matched {
		t.Fatal("missing predicate ignored")
	}
}
