package httpapi

import (
	"encoding/json"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/declarative"
	"github.com/ohmyrasp/control-plane/internal/generated"
)

// servedPolicyDocument is the body the server answers a policy pull with, as
// the daemon receives (and installs) it.
func servedPolicyDocument(t *testing.T, document control.AgentPolicy) []byte {
	t.Helper()
	recorder := httptest.NewRecorder()
	if err := generated.GetAgentPolicy200JSONResponse(openAPIAgentPolicyDocument(document)).VisitGetAgentPolicyResponse(recorder); err != nil {
		t.Fatalf("encode the policy document: %v", err)
	}
	return recorder.Body.Bytes()
}

// The budget measures the rules as the control package encodes them; the
// daemon installs what the server serves. They must cost the same, or the
// budget measures a document nobody pulls.
func TestPulledRulesAreTheBytesTheBudgetMeasures(t *testing.T) {
	now := func() time.Time { return time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC) }
	client := newTestClientWithServer(t, NewServer(testMemoryStore(now), discardLogger()))
	app := defaultAppHeaders()

	zero := false
	rules := []control.Rule{
		{Name: `Quotes "and" back\slashes`, Hook: "sql", Algorithm: "sql_userinput", Action: "block", Severity: "high",
			Expression: `algorithm == "sql_userinput"`, Tags: []string{"a\"b", `c\d`, "<script>&"}, Description: "line\nbreak\ttab \u2028 caf\u00e9 \U0001F600"},
		{Name: "Declarative", Hook: "command", Type: "declarative", Action: "log", OutsideRequest: &zero,
			When: []declarative.Predicate{{Field: "arg", Op: "contains", Value: `a "b" \ c`}}},
		{Name: "Plain", Hook: "readfile", Action: "ignore", Expression: "message contains x"},
	}
	policyID := client.createPolicy(t, "Budget", rules)
	client.assign(t, applicationScope("app_default"), policyID, 1)
	register := client.raw(t, http.MethodPost, "/api/v1/agents/register", "", app, map[string]any{
		"environment_id": "env_default", "hostname": "checkout-1", "runtime": "java", "version": "1.4.0",
	})
	var agent struct{ ID string }
	if err := json.Unmarshal(register.Body.Bytes(), &agent); err != nil || agent.ID == "" {
		t.Fatalf("register: %v %s", err, register.Body.String())
	}
	pulled := client.raw(t, http.MethodGet, "/api/v1/agents/"+agent.ID+"/policy", "", app, nil)
	if pulled.Code != http.StatusOK {
		t.Fatalf("pull: %d %s", pulled.Code, pulled.Body.String())
	}

	stored, err := client.store.GetAgentPolicy(t.Context(), agent.ID)
	if err != nil {
		t.Fatal(err)
	}
	measured, err := json.Marshal(stored.Rules)
	if err != nil {
		t.Fatal(err)
	}
	var document struct {
		Rules json.RawMessage `json:"rules"`
	}
	if err := json.Unmarshal(pulled.Body.Bytes(), &document); err != nil {
		t.Fatal(err)
	}
	// The server writes a rule's members in another order than the control
	// package does, which costs nothing: the same members, byte for byte in
	// size and in what each quote and backslash adds.
	if len(document.Rules) != len(measured) || control.EscapedRulesBytes(document.Rules) != control.EscapedRulesBytes(measured) {
		t.Fatalf("the served rules cost %d bytes (%d escaped), the budget measures %d (%d escaped):\n served   %s\n measured %s",
			len(document.Rules), control.EscapedRulesBytes(document.Rules), len(measured), control.EscapedRulesBytes(measured), document.Rules, measured)
	}
}

// The control file spends escapedCost bytes on a document: its length, a byte
// more for each quote and backslash, and a newline escaped to two bytes.
func escapedCost(document []byte) int {
	return control.EscapedRulesBytes(document) + strings.Count(string(document), "\n")
}

// PolicyDocumentEnvelopeBytes is what the document an agent pulls holds around
// its rules, measured on the largest such document the server builds from the
// defaults, so that a member added to the document fails here until the budget
// says so.
//
// Settings' typed decision model made that document smaller (under 1 KiB)
// than the shape fleet measured, while the reservation stays 2 KiB, the value
// the daemon's budget replay mirrors (SERVED_DOCUMENT_ENVELOPE_BYTES). Until
// plan D7 recalculates the control envelope on both sides, the reservation
// must hold the document, not equal its rounded measure.
func TestPolicyDocumentEnvelopeIsWhatTheServedDocumentHoldsAroundItsRules(t *testing.T) {
	stamp := time.Date(2026, 12, 19, 18, 26, 43, 123456789, time.UTC)
	// The largest document from the defaults: an operator configured the
	// default decision model, enabled on every hook it can adjudicate.
	model := control.DefaultDecisionModel()
	model.Enabled = true
	configured := control.StoredSettings{Fields: control.SettingsFields{DecisionModel: &model}, Revision: 1}
	scope := control.SettingsScope{ApplicationID: control.NewID("app")}
	document := control.AgentPolicy{
		PolicyID: control.NewID("pol"), Version: math.MaxInt32,
		CreatedAt: stamp, AssignedAt: stamp,
		Config: control.ResolveSettings(scope, configured, control.StoredSettings{}).AgentConfig(),
		Rules:  []control.Rule{},
	}
	body := servedPolicyDocument(t, document)
	if !strings.Contains(string(body), `"rules":[]`) {
		t.Fatalf("the document does not show its empty rules where expected: %s", body)
	}
	around := escapedCost(body) - len("[]")
	if around > control.PolicyDocumentEnvelopeBytes {
		t.Fatalf("PolicyDocumentEnvelopeBytes is %d; the served document holds %d bytes around its rules:\n%s",
			control.PolicyDocumentEnvelopeBytes, around, body)
	}
}

// The control plane and the daemon keep the room the control file has to one
// file, java-agent/contracts/agent-daemon/control/limits.properties. The
// daemon's tests compare its own constant and the envelope it measures with
// that file; this compares the API's.
func TestControlFileBudgetMatchesTheDaemonContract(t *testing.T) {
	text, err := os.ReadFile(filepath.Join("..", "..", "..", "java-agent", "contracts", "agent-daemon", "control", "limits.properties"))
	if err != nil {
		t.Fatal(err)
	}
	limits := map[string]int{}
	for _, line := range strings.Split(string(text), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if line = strings.TrimSpace(line); line == "" || strings.HasPrefix(line, "#") || !ok {
			continue
		}
		number, err := strconv.Atoi(strings.TrimSpace(value))
		if err != nil {
			t.Fatalf("limits.properties %q: %v", line, err)
		}
		limits[strings.TrimSpace(key)] = number
	}
	for key, constant := range map[string]int{
		"max_control_bytes":      control.MaxControlFileBytes,
		"control_envelope_bytes": control.ControlFileEnvelopeBytes,
	} {
		if limits[key] != constant {
			t.Errorf("limits.properties %s is %d, the control package's constant is %d", key, limits[key], constant)
		}
	}
}
