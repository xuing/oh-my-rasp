package httpapi

import (
	"encoding/json"
	"testing"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/generated"
)

func TestDeclarativeRuleTransportAndSimulation(t *testing.T) {
	const input = `{"name":"report label","hook":"request","type":"declarative","action":"log","outside_request":false,"when":[{"field":"request.param.label","op":"equals","value":"reports"}],"expression":"arg.contains == \"sample\""}`
	var request generated.RuleInput
	if err := json.Unmarshal([]byte(input), &request); err != nil {
		t.Fatal(err)
	}
	rule := controlRuleFromOpenAPI(request)
	if validated := control.ValidateRules([]control.Rule{rule}); !validated.Valid {
		t.Fatal(validated.Errors)
	}
	stored, err := json.Marshal(rule)
	if err != nil {
		t.Fatal(err)
	}
	var loaded control.Rule
	if err := json.Unmarshal(stored, &loaded); err != nil {
		t.Fatal(err)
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
