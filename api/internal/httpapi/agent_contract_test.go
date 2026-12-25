package httpapi

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
)

// The daemon keeps every upload within the structural limits it shares with
// the API (max_upload_values and max_upload_depth of the contract file
// below), leaving out what would not fit. The bodies it uploads at those
// limits, which its own test writes to testdata/daemon_uploads (a batch of
// one detection holding exactly 65,536 values, 16 deep, its single-event
// fallback, a registration, a heartbeat and 500 rule-overhead samples), pass
// the edge; the batch with one value more, or one level deeper, does not.
func TestTheDaemonsUploadsAtTheSharedLimitsPassTheEdge(t *testing.T) {
	contract, err := os.ReadFile("../../../java-agent/contracts/agent-daemon/control/limits.properties")
	if err != nil {
		t.Fatal(err)
	}
	limits := map[string]string{}
	for line := range strings.Lines(string(contract)) {
		if name, value, ok := strings.Cut(strings.TrimSpace(line), "="); ok && !strings.HasPrefix(name, "#") {
			limits[name] = value
		}
	}
	// The daemon sends batches of up to MAX_BATCH_PAYLOAD_BYTES
	// (daemon/src/uploader/shipper.rs).
	const daemonBatchBytes = 2<<20 - 4096
	if batch := bodyPlan(t, "IngestEventBatch").Limits; limits["max_upload_values"] != strconv.Itoa(batch.Values) || limits["max_upload_depth"] != strconv.Itoa(batch.Depth) || batch.Bytes < daemonBatchBytes {
		t.Fatalf("an event batch takes %d bytes, %d values, %d deep; the daemon sends %d bytes and the contract file says %s values, %s deep", batch.Bytes, batch.Values, batch.Depth, daemonBatchBytes, limits["max_upload_values"], limits["max_upload_depth"])
	}

	client, dispatched := newRecordingClient(t, NewServer(testStore(t, time.Now), discardLogger()))
	upload := func(name string) []byte {
		body, err := os.ReadFile(filepath.Join("testdata", "daemon_uploads", name+".json"))
		if err != nil {
			t.Fatal(err)
		}
		return body
	}
	// The heartbeat names the agent the registration registers.
	var agentID string
	for _, tc := range []struct{ fixture, target, operation string }{
		{"registration", "/api/v1/agents/register", "RegisterAgent"},
		{"heartbeat", "/api/v1/agents/{agentID}/heartbeat", "HeartbeatAgent"},
		{"batch", "/api/v1/events/batch", "IngestEventBatch"},
		{"fallback", "/api/v1/events/attack", "IngestAttackEvent"},
		{"telemetry", "/api/v1/telemetry/rule-overhead", "IngestRuleOverhead"},
	} {
		target := strings.Replace(tc.target, "{agentID}", agentID, 1)
		rec := client.rawBody(t, http.MethodPost, target, "", defaultAppHeaders(), string(upload(tc.fixture)))
		if requests := dispatched.take(tc.operation); len(requests) != 1 {
			t.Fatalf("%s: expected the edge to pass the daemon's upload to %s, got %d: %.300s", tc.fixture, tc.operation, rec.Code, rec.Body.String())
		}
		if tc.fixture == "registration" {
			var registered struct{ ID string }
			if err := json.Unmarshal(rec.Body.Bytes(), &registered); err != nil || registered.ID == "" {
				t.Fatalf("expected the registration to register an agent, got %d: %s", rec.Code, rec.Body.String())
			}
			agentID = registered.ID
		}
	}

	for _, tc := range []struct {
		name    string
		change  func(attributes map[string]any)
		message string
	}{
		{"one value more", func(attributes map[string]any) {
			attributes["detail.fill"] = append(attributes["detail.fill"].([]any), json.Number("0"))
		}, "Request body holds more JSON values than this operation takes."},
		{"one level deeper, as many values", func(attributes map[string]any) {
			attributes["detail.deepest"] = []any{attributes["detail.deepest"]}
			fill := attributes["detail.fill"].([]any)
			attributes["detail.fill"] = fill[:len(fill)-1]
		}, "Request body nests deeper than this operation takes."},
	} {
		decoder := json.NewDecoder(bytes.NewReader(upload("batch")))
		decoder.UseNumber()
		var batch map[string]any
		if err := decoder.Decode(&batch); err != nil {
			t.Fatal(err)
		}
		tc.change(batch["events"].([]any)[0].(map[string]any)["attributes"].(map[string]any))
		body, err := json.Marshal(batch)
		if err != nil {
			t.Fatal(err)
		}
		rec := client.rawBody(t, http.MethodPost, "/api/v1/events/batch", "", defaultAppHeaders(), string(body))
		assertErrorBody(t, rec, http.StatusBadRequest, map[string]any{"error": "batch_too_large", "message": tc.message})
		if requests := dispatched.take("IngestEventBatch"); len(requests) != 0 {
			t.Errorf("%s: expected the batch refused at the edge, the handler received it", tc.name)
		}
	}
}

// A host may run an agent of an older release beside a current daemon and API.
// Every example of a detection, from the present agent and from the older ones,
// is stored with the rule and the action that the agent wrote.
func TestDetectionsOfPresentAndOlderAgentsAreStored(t *testing.T) {
	client := newTestClient(t)
	token := client.login(t)
	examples, err := filepath.Glob("../../../java-agent/contracts/agent-daemon/events/*/detection-*.json")
	if err != nil || len(examples) == 0 {
		t.Fatalf("expected examples of detections, got %v, %v", examples, err)
	}
	for _, path := range examples {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var event struct {
			Hook, Algorithm, Action, Message string
			Confidence                       int
			Scope                            string `json:"evidence_scope"`
			Details, Request                 map[string]any
		}
		if err := json.Unmarshal(raw, &event); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		// As detection_attributes in daemon/src/model.rs puts them together.
		attributes := map[string]any{"action": event.Action, "confidence": event.Confidence}
		if event.Scope != "" {
			attributes["evidence_scope"] = event.Scope
		}
		for name, value := range event.Details {
			attributes["detail."+name] = value
		}
		for _, name := range []string{"method", "uri", "query", "remote_addr"} {
			if value, ok := event.Request[name]; ok {
				attributes["request."+name] = value
			}
		}
		stored := client.requestWithHeaders(t, http.MethodPost, "/api/v1/events/attack", defaultAppHeaders(), map[string]any{
			"application_id": "app_default", "environment_id": "env_default",
			"hook": event.Hook, "algorithm": event.Algorithm, "severity": "high", "message": event.Message, "attributes": attributes,
		})
		listed := client.request(t, http.MethodGet, "/api/v1/events/"+stringValue(t, stored, "id"), token, nil)
		if listed["algorithm"] != event.Algorithm || !reflect.DeepEqual(listed["attributes"], decodedJSON(t, attributes)) {
			t.Errorf("%s: expected the event as the agent wrote it, got %v", path, listed)
		}
	}
}

// decodedJSON returns the attributes as a JSON response holds them.
func decodedJSON(t *testing.T, attributes map[string]any) map[string]any {
	t.Helper()
	raw, err := json.Marshal(attributes)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// The Java agent and the daemon parse these responses and branch on their
// status and error codes, and agents in the field are not upgraded in step
// with the control plane. A diff in testdata/agent_contract is a breaking
// change to them, not a fixture to refresh.
func TestAgentContractResponsesMatchGoldenFiles(t *testing.T) {
	now := func() time.Time { return time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC) }
	client := newTestClientWithServer(t, NewServer(testStore(t, now), discardLogger()))
	app := defaultAppHeaders()

	register := client.raw(t, http.MethodPost, "/api/v1/agents/register", "", app, map[string]any{
		"environment_id": "env_default", "hostname": "checkout-1", "runtime": "java", "version": "1.4.0",
	})
	assertAgentGolden(t, "register", register)
	var agent struct{ ID string }
	if err := json.Unmarshal(register.Body.Bytes(), &agent); err != nil || agent.ID == "" {
		t.Fatalf("register returned no agent id: %v %s", err, register.Body.String())
	}
	agentPath := "/api/v1/agents/" + agent.ID

	assertAgentGolden(t, "policy_empty", client.raw(t, http.MethodGet, agentPath+"/policy", "", app, nil))
	assertAgentGolden(t, "heartbeat", client.raw(t, http.MethodPost, agentPath+"/heartbeat", "", app, map[string]any{"status": "online"}))

	policyID := client.createPolicy(t, "Checkout protection", []control.Rule{{
		Name: "Block SQL user input", Hook: "sql", Algorithm: "sql_userinput",
		Action: "block", Severity: "high", Expression: `algorithm == "sql_userinput"`,
	}})
	client.assign(t, applicationScope("app_default"), policyID, 1)
	pulled := client.raw(t, http.MethodGet, agentPath+"/policy", "", app, nil)
	assertAgentGolden(t, "policy_active", pulled)
	assertPulledPolicy(t, pulled, policyID, 1)

	batch := func(events ...map[string]any) *httptest.ResponseRecorder {
		return client.raw(t, http.MethodPost, "/api/v1/events/batch", "", app, map[string]any{
			"application_id": "app_default", "environment_id": "env_default", "agent_id": agent.ID, "events": events,
		})
	}
	assertAgentGolden(t, "batch_accepted", batch(
		map[string]any{"client_event_id": "evt_client_1", "type": "attack", "hook": "sql", "algorithm": "sql_userinput", "severity": "critical", "message": "SQL injection blocked"},
		map[string]any{"client_event_id": "evt_client_2", "type": "crash", "severity": "high", "message": "agent restarted"},
	))
	assertAgentGolden(t, "batch_partial", batch(
		map[string]any{"client_event_id": "evt_client_1", "type": "attack", "severity": "critical", "message": "retried"},
		map[string]any{"client_event_id": "evt_client_3", "type": "bogus", "severity": "high", "message": "unknown type"},
		map[string]any{"client_event_id": "evt_client_4", "type": "error", "severity": "low", "message": ""},
		map[string]any{"type": "performance", "severity": "low", "message": "slow request"},
	))

	assertAgentGolden(t, "telemetry_accepted", client.raw(t, http.MethodPost, "/api/v1/telemetry/rule-overhead", "", app, map[string]any{
		"application_id": "app_default", "environment_id": "env_default", "agent_id": agent.ID,
		"samples": []map[string]any{{
			"policy_id": "pol_default", "policy_version": 2, "rule_id": "sql_regex", "hook": "sql",
			"executions": 1500, "blocked": 4, "total_ns": 75_000_000, "max_ns": 850_000,
		}},
	}))

	assertAgentGolden(t, "agent_not_found", client.raw(t, http.MethodPost, "/api/v1/agents/agt_missing/heartbeat", "", app, map[string]any{"status": "online"}))
	assertAgentGolden(t, "policy_agent_not_found", client.raw(t, http.MethodGet, "/api/v1/agents/agt_missing/policy", "", app, nil))
	assertAgentGolden(t, "batch_agent_not_found", client.raw(t, http.MethodPost, "/api/v1/events/batch", "", app, map[string]any{
		"application_id": "app_default", "environment_id": "env_default", "agent_id": "agt_missing",
		"events": []map[string]any{{"client_event_id": "evt_client_1", "type": "attack", "severity": "critical", "message": "SQL injection blocked"}},
	}))
	badSecret := map[string]string{"X-OhMyRasp-App-ID": app["X-OhMyRasp-App-ID"], "X-OhMyRasp-App-Secret": "wrong-secret"}
	assertAgentGolden(t, "bad_app_secret", client.raw(t, http.MethodPost, "/api/v1/agents/register", "", badSecret, map[string]any{
		"environment_id": "env_default", "hostname": "checkout-1", "version": "1.4.0",
	}))

	limited := newTestClientWithServer(t, NewServer(testStore(t, now), discardLogger()).
		WithRateLimiter(staticLimiter{allowed: false}, 1, 30*time.Second))
	rateLimited := limited.raw(t, http.MethodPost, "/api/v1/agents/register", "", app, map[string]any{
		"environment_id": "env_default", "hostname": "checkout-1", "version": "1.4.0",
	})
	assertAgentGolden(t, "rate_limited", rateLimited)
	if got := rateLimited.Header().Get("Retry-After"); got != "30" {
		t.Fatalf("agents back off by the Retry-After header: expected 30, got %q", got)
	}
}

// The daemon reads policy_id and policy_version from registration and
// heartbeat responses and treats a missing member as "no policy assigned", so
// an agent that silently loses them stops applying its policy.
func TestAgentContractAssignedAgentResponsesMatchGoldenFiles(t *testing.T) {
	now := func() time.Time { return time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC) }
	client := newTestClientWithServer(t, NewServer(testStore(t, now), discardLogger()))
	app := defaultAppHeaders()

	policyID := client.createPolicy(t, "Checkout protection", []control.Rule{{
		Name: "Block SQL user input", Hook: "sql", Algorithm: "sql_userinput",
		Action: "block", Severity: "high", Expression: `algorithm == "sql_userinput"`,
	}})
	const assignedVersion = 1
	client.assign(t, applicationScope("app_default"), policyID, assignedVersion)

	register := client.raw(t, http.MethodPost, "/api/v1/agents/register", "", app, map[string]any{
		"environment_id": "env_default", "hostname": "checkout-1", "runtime": "java", "version": "1.4.0",
	})
	assertAgentGolden(t, "register_assigned", register)
	assertAssignment(t, "register_assigned", register, policyID, assignedVersion)
	var agent struct{ ID string }
	if err := json.Unmarshal(register.Body.Bytes(), &agent); err != nil || agent.ID == "" {
		t.Fatalf("register returned no agent id: %v %s", err, register.Body.String())
	}
	heartbeat := client.raw(t, http.MethodPost, "/api/v1/agents/"+agent.ID+"/heartbeat", "", app, map[string]any{"status": "online"})
	assertAgentGolden(t, "heartbeat_assigned", heartbeat)
	assertAssignment(t, "heartbeat_assigned", heartbeat, policyID, assignedVersion)
}

// assertAssignment checks what the goldens cannot: they replace every policy ID
// with "<pol_id>" and compare numbers as float64. The daemon uses the policy ID
// to pull the policy and reads policy_version with Value::as_i64, which
// rejects 1.0 and falls back to 0.
func assertAssignment(t *testing.T, name string, rec *httptest.ResponseRecorder, policyID string, version int64) {
	t.Helper()
	var body struct {
		PolicyID      string      `json:"policy_id"`
		PolicyVersion json.Number `json:"policy_version"`
	}
	decoder := json.NewDecoder(bytes.NewReader(rec.Body.Bytes()))
	decoder.UseNumber()
	if err := decoder.Decode(&body); err != nil {
		t.Fatalf("%s: decode assignment: %v; body=%s", name, err, rec.Body.String())
	}
	if body.PolicyID != policyID {
		t.Fatalf("%s: policy_id is %q, the rolled-out policy is %q", name, body.PolicyID, policyID)
	}
	if body.PolicyVersion.String() != strconv.FormatInt(version, 10) {
		t.Fatalf("%s: policy_version is %s, want the JSON integer %d", name, body.PolicyVersion, version)
	}
}

// assertPulledPolicy checks the identity of the pulled document, which the
// golden hides: the policy the agent was assigned and the integer version it
// installs.
func assertPulledPolicy(t *testing.T, rec *httptest.ResponseRecorder, policyID string, version int64) {
	t.Helper()
	var body struct {
		PolicyID string      `json:"policy_id"`
		Version  json.Number `json:"version"`
	}
	decoder := json.NewDecoder(bytes.NewReader(rec.Body.Bytes()))
	decoder.UseNumber()
	if err := decoder.Decode(&body); err != nil {
		t.Fatalf("decode the pulled policy: %v; body=%s", err, rec.Body.String())
	}
	if body.PolicyID != policyID || body.Version.String() != strconv.FormatInt(version, 10) {
		t.Fatalf("the pulled policy is %q version %s, want %q version %d", body.PolicyID, body.Version, policyID, version)
	}
}

var (
	generatedID = regexp.MustCompile(`^([a-z]+)_[0-9a-f]{8,}$`)
	timestamp   = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$`)
)

// assertAgentGolden compares the status and body with testdata/agent_contract/<name>.json.
// Generated IDs become "<prefix_id>" and timestamps "<timestamp>"; every
// other member name and value must match exactly.
func assertAgentGolden(t *testing.T, name string, rec *httptest.ResponseRecorder) {
	t.Helper()
	var body any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("%s: response is not JSON: %v; body=%s", name, err, rec.Body.String())
	}
	got := map[string]any{"status": float64(rec.Code), "body": normalizeContractValue(body)}
	path := filepath.Join("testdata", "agent_contract", name+".json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%s: read golden file: %v", name, err)
	}
	var want any
	if err := json.Unmarshal(raw, &want); err != nil {
		t.Fatalf("%s: golden file is not JSON: %v", name, err)
	}
	if !reflect.DeepEqual(got, want) {
		var pretty bytes.Buffer
		encoder := json.NewEncoder(&pretty)
		encoder.SetIndent("", "  ")
		encoder.SetEscapeHTML(false)
		_ = encoder.Encode(got)
		t.Fatalf("%s: agent contract changed; response is now:\n%s", name, pretty.String())
	}
}

func normalizeContractValue(value any) any {
	switch v := value.(type) {
	case map[string]any:
		out := make(map[string]any, len(v))
		for key, item := range v {
			out[key] = normalizeContractValue(item)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = normalizeContractValue(item)
		}
		return out
	case string:
		if match := generatedID.FindStringSubmatch(v); match != nil {
			return "<" + match[1] + "_id>"
		}
		if timestamp.MatchString(v) {
			return "<timestamp>"
		}
		return v
	default:
		return v
	}
}
