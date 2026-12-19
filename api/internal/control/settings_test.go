package control_test

import (
	"encoding/json"
	"errors"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/ohmyrasp/control-plane/internal/control"
)

// decisionModelInput is a valid DecisionModelInput with the given members
// replaced (a nil value removes the member).
func decisionModelInput(changes map[string]any) json.RawMessage {
	input := map[string]any{
		"enabled": true, "provider": "generic_http", "endpoint": "https://scorer.example.com/v1/score", "model": "small",
		"block_threshold": 0.9, "log_threshold": 0.5, "timeout_ms": 1500, "fail_mode": "open", "trigger_mode": "suspicious_miss",
		"require_suspicious": true, "enabled_hooks": []string{"sql"}, "uri_allowlist": []string{}, "uri_excludelist": []string{},
	}
	for member, value := range changes {
		if value == nil {
			delete(input, member)
		} else {
			input[member] = value
		}
	}
	raw, err := json.Marshal(input)
	if err != nil {
		panic(err)
	}
	return raw
}

func ptr[T any](value T) *T { return &value }

// problems lists a validation error's fields as "path code".
func problems(t *testing.T, err error) []string {
	t.Helper()
	var validation control.ValidationError
	if !errors.As(err, &validation) {
		t.Fatalf("expected a validation error, got %v", err)
	}
	out := []string{}
	for _, field := range validation.Fields {
		out = append(out, field.Path+" "+field.Code)
	}
	return out
}

func TestSettingsPatchErrorsPointAtTheFieldsTheConsoleShows(t *testing.T) {
	long := strings.Repeat("a", 257)
	hooks := append(slices.Clone(control.SemanticDecisionHooks), "sql")
	many := make([]string, 129)
	for i := range many {
		many[i] = "/p" + strings.Repeat("x", i)
	}
	model := func(changes map[string]any) control.SettingsPatch {
		return control.SettingsPatch{ExpectedRevision: "0", DecisionModel: decisionModelInput(changes)}
	}
	for _, tc := range []struct {
		name  string
		patch control.SettingsPatch
		want  []string
	}{
		{"no revision", control.SettingsPatch{Hardening: &control.HardeningFields{Mode: ptr("enforce")}}, []string{"/expected_revision required"}},
		{"nothing to change", control.SettingsPatch{ExpectedRevision: "0"}, []string{" required"}},
		{"empty hardening", control.SettingsPatch{ExpectedRevision: "0", Hardening: &control.HardeningFields{}}, []string{"/hardening invalid"}},
		{"empty allowlist", control.SettingsPatch{ExpectedRevision: "0", Allowlist: &control.AllowlistFields{}}, []string{"/allowlist invalid"}},
		{"mode is case-sensitive", control.SettingsPatch{ExpectedRevision: "0", Hardening: &control.HardeningFields{Mode: ptr("Enforce")}}, []string{"/hardening/mode invalid_format"}},
		{"outside_request is case-sensitive", control.SettingsPatch{ExpectedRevision: "0", Hardening: &control.HardeningFields{OutsideRequest: ptr("LOG")}}, []string{"/hardening/outside_request invalid_format"}},
		{"too many allowlist entries", control.SettingsPatch{ExpectedRevision: "0", Allowlist: &control.AllowlistFields{Entries: &many}}, []string{"/allowlist/entries too_long"}},
		{"bad allowlist entries", control.SettingsPatch{ExpectedRevision: "0", Allowlist: &control.AllowlistFields{Entries: &[]string{"/ok", "", long, "/a\tb", "/b\x7f"}}},
			[]string{"/allowlist/entries/1 too_short", "/allowlist/entries/2 too_long", "/allowlist/entries/3 invalid_format", "/allowlist/entries/4 invalid_format"}},
		{"clear an unknown field", control.SettingsPatch{ExpectedRevision: "0", Clear: []string{"alerts.delivery"}}, []string{"/clear/0 invalid_format"}},
		{"clear twice", control.SettingsPatch{ExpectedRevision: "0", Clear: []string{"decision_model", "decision_model"}}, []string{"/clear/1 invalid"}},
		{"set and clear", control.SettingsPatch{ExpectedRevision: "0", Hardening: &control.HardeningFields{Mode: ptr("enforce")}, Clear: []string{"hardening.mode"}}, []string{"/clear/0 conflict"}},
		{"decision model not an object", control.SettingsPatch{ExpectedRevision: "0", DecisionModel: json.RawMessage(`[]`)}, []string{"/decision_model invalid_type"}},
		{"omitted members", model(map[string]any{"enabled": nil, "log_threshold": nil}), []string{"/decision_model/enabled required", "/decision_model/log_threshold required"}},
		{"wrong member types", model(map[string]any{"timeout_ms": 1500.5, "enabled": "yes", "enabled_hooks": "sql"}),
			[]string{"/decision_model/enabled invalid_type", "/decision_model/timeout_ms invalid_type", "/decision_model/enabled_hooks invalid_type"}},
		{"api key", model(map[string]any{"api_key": "sk-live"}), []string{"/decision_model/api_key not_allowed"}},
		{"provider is case-sensitive", model(map[string]any{"provider": "JEV"}), []string{"/decision_model/provider invalid_format"}},
		{"plain http endpoint", model(map[string]any{"endpoint": "http://scorer.example.com/v1"}), []string{"/decision_model/endpoint invalid_format"}},
		{"endpoint credentials", model(map[string]any{"endpoint": "https://user:pass@scorer.example.com/v1"}), []string{"/decision_model/endpoint invalid_format"}},
		{"endpoint query", model(map[string]any{"endpoint": "https://scorer.example.com/v1?api_key=x"}), []string{"/decision_model/endpoint invalid_format"}},
		{"endpoint empty fragment", model(map[string]any{"endpoint": "https://scorer.example.com/v1#"}), []string{"/decision_model/endpoint invalid_format"}},
		{"loopback endpoint", model(map[string]any{"endpoint": "https://127.0.0.1/v1"}), []string{"/decision_model/endpoint invalid_format"}},
		{"metadata endpoint", model(map[string]any{"endpoint": "https://169.254.169.254/latest"}), []string{"/decision_model/endpoint invalid_format"}},
		{"shared address space endpoint", model(map[string]any{"endpoint": "https://100.64.0.10/v1"}), []string{"/decision_model/endpoint invalid_format"}},
		{"local name endpoint", model(map[string]any{"endpoint": "https://scorer.local/v1"}), []string{"/decision_model/endpoint invalid_format"}},
		{"enabled without endpoint", model(map[string]any{"endpoint": " "}), []string{"/decision_model/endpoint required"}},
		{"endpoint too long", model(map[string]any{"endpoint": "https://scorer.example.com/" + strings.Repeat("a", 2048)}), []string{"/decision_model/endpoint too_long"}},
		{"model too long", model(map[string]any{"model": strings.Repeat("m", 201)}), []string{"/decision_model/model too_long"}},
		{"block threshold zero", model(map[string]any{"block_threshold": 0}), []string{"/decision_model/block_threshold out_of_range", "/decision_model/log_threshold out_of_range"}},
		{"block threshold above one", model(map[string]any{"block_threshold": 1.2}), []string{"/decision_model/block_threshold out_of_range"}},
		{"log above block", model(map[string]any{"block_threshold": 0.6, "log_threshold": 0.8}), []string{"/decision_model/log_threshold out_of_range"}},
		{"negative log threshold", model(map[string]any{"log_threshold": -0.1}), []string{"/decision_model/log_threshold out_of_range"}},
		{"timeout too short", model(map[string]any{"timeout_ms": 99}), []string{"/decision_model/timeout_ms out_of_range"}},
		{"timeout too long", model(map[string]any{"timeout_ms": 15001}), []string{"/decision_model/timeout_ms out_of_range"}},
		{"fail mode", model(map[string]any{"fail_mode": "panic"}), []string{"/decision_model/fail_mode invalid_format"}},
		{"trigger mode", model(map[string]any{"trigger_mode": "always"}), []string{"/decision_model/trigger_mode invalid_format"}},
		{"hooks outside the allowed set", model(map[string]any{"enabled_hooks": []string{"sql", "base64", "SQL"}}),
			[]string{"/decision_model/enabled_hooks/1 not_allowed", "/decision_model/enabled_hooks/2 not_allowed"}},
		{"repeated hook", model(map[string]any{"enabled_hooks": []string{"sql", "command", "sql"}}), []string{"/decision_model/enabled_hooks/2 invalid"}},
		{"more hooks than there are", model(map[string]any{"enabled_hooks": hooks}), []string{"/decision_model/enabled_hooks too_long"}},
		{"too many URI patterns", model(map[string]any{"uri_allowlist": many}), []string{"/decision_model/uri_allowlist too_long"}},
		{"URI pattern too long before trimming", model(map[string]any{"uri_excludelist": []string{" " + strings.Repeat("a", 256)}}), []string{"/decision_model/uri_excludelist/0 too_long"}},
		{"URI pattern with a control character", model(map[string]any{"uri_allowlist": []string{"/ok", "/a\x01"}}), []string{"/decision_model/uri_allowlist/1 invalid_format"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := control.PrepareSettingsPatch(tc.patch)
			if got := problems(t, err); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("expected %q, got %q", tc.want, got)
			}
		})
	}
}

func TestDecisionModelInputIsNormalized(t *testing.T) {
	current := control.ResolveSettings(control.SettingsScope{ApplicationID: "app"}, control.StoredSettings{}, control.StoredSettings{})
	apply := func(changes map[string]any) control.DecisionModel {
		t.Helper()
		change, err := control.PrepareSettingsPatch(control.SettingsPatch{ExpectedRevision: "0", DecisionModel: decisionModelInput(changes)})
		if err != nil {
			t.Fatal(err)
		}
		fields, err := control.ApplySettingsChange(change, current)
		if err != nil {
			t.Fatal(err)
		}
		return *fields.DecisionModel
	}
	got := apply(map[string]any{
		"endpoint": " https://scorer.example.com/v1 ", "model": " small ", "enabled_hooks": []string{"sql", "command"},
		"uri_allowlist": []string{" /a ", "/a", "", "  ", "/b"}, "cache_ttl_secs": 60, "api_key": "",
	})
	want := control.DecisionModel{
		Enabled: true, Provider: "generic_http", Endpoint: "https://scorer.example.com/v1", Model: "small", BlockThreshold: 0.9,
		LogThreshold: 0.5, TimeoutMs: 1500, FailMode: "open", TriggerMode: "suspicious_miss", RequireSuspicious: true,
		EnabledHooks: []string{"command", "sql"}, URIAllowlist: []string{"/a", "/b"}, URIExcludelist: []string{},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("expected %+v, got %+v", want, got)
	}
	// An empty endpoint and model take the provider's defaults where it has them.
	jev := apply(map[string]any{"provider": "jev", "endpoint": "", "model": ""})
	if jev.Endpoint != control.DefaultDecisionModelEndpoint || jev.Model != control.DefaultDecisionModelModel {
		t.Fatalf("expected the jev defaults, got %+v", jev)
	}
	disabled := apply(map[string]any{"enabled": false, "endpoint": "", "model": ""})
	if disabled.Endpoint != "" || disabled.Model != "" {
		t.Fatalf("a disabled generic model may leave its endpoint empty, got %+v", disabled)
	}
}

func TestSettingsLayerEnvironmentOverApplicationOverDefaults(t *testing.T) {
	scope := control.SettingsScope{ApplicationID: "app", EnvironmentID: "env"}
	model := control.DefaultDecisionModel()
	model.Enabled = true
	application := control.StoredSettings{Revision: 3, Fields: control.SettingsFields{
		Hardening:     control.HardeningFields{Mode: ptr("enforce"), OutsideRequest: ptr("log")},
		Allowlist:     control.AllowlistFields{Entries: &[]string{"/health"}},
		DecisionModel: &model,
	}}
	environment := control.StoredSettings{Revision: 2, Fields: control.SettingsFields{
		Hardening: control.HardeningFields{BlockReflectionAbuse: ptr(false), OutsideRequest: ptr("block")},
	}}

	env := control.ResolveSettings(scope, application, environment)
	wantHardening := control.Hardening{Mode: "enforce", BlockReflectionAbuse: false, BlockProcessExecution: true, OutsideRequest: "block"}
	if env.Effective.Hardening != wantHardening {
		t.Fatalf("expected %+v, got %+v", wantHardening, env.Effective.Hardening)
	}
	wantSources := control.SettingsSources{
		Mode: control.SourceApplication, BlockReflectionAbuse: control.SourceEnvironment, BlockProcessExecution: control.SourceDefault,
		OutsideRequest: control.SourceEnvironment, AllowlistEnabled: control.SourceDefault, AllowlistEntries: control.SourceApplication,
		DecisionModel: control.SourceApplication,
	}
	if env.Sources != wantSources {
		t.Fatalf("expected sources %+v, got %+v", wantSources, env.Sources)
	}
	if env.Revision != "3.2" || !reflect.DeepEqual(env.Own, environment.Fields) {
		t.Fatalf("expected the environment's own fields at revision 3.2, got %q %+v", env.Revision, env.Own)
	}
	if config := env.AgentConfig(); config.DecisionModel == nil || !config.DecisionModel.Enabled || config.Hardening != wantHardening {
		t.Fatalf("expected the agents to receive the inherited decision model and hardening, got %+v", config)
	}

	app := control.ResolveSettings(control.SettingsScope{ApplicationID: "app"}, application, control.StoredSettings{})
	if app.Revision != "3" || app.Sources.OutsideRequest != control.SourceApplication || app.Effective.Hardening.OutsideRequest != "log" {
		t.Fatalf("the application's view ignores its environments, got %+v", app)
	}

	bare := control.ResolveSettings(scope, control.StoredSettings{}, control.StoredSettings{})
	if bare.Sources.DecisionModel != control.SourceDefault || !reflect.DeepEqual(bare.Effective.DecisionModel, control.DefaultDecisionModel()) {
		t.Fatalf("an unconfigured decision model reads as the server defaults, got %+v", bare.Effective.DecisionModel)
	}
	if bare.AgentConfig().DecisionModel != nil {
		t.Fatal("an unconfigured decision model must not reach the agents: each host daemon keeps its own")
	}
	if bare.Revision != "0.0" || bare.Effective.Hardening != control.DefaultHardening() || bare.Effective.Allowlist.Entries == nil {
		t.Fatalf("expected the defaults at revision 0.0, got %+v", bare)
	}
}

func TestSettingsChangeAppliesAgainstTheCurrentRevisionOnly(t *testing.T) {
	scope := control.SettingsScope{ApplicationID: "app", EnvironmentID: "env"}
	stored := control.StoredSettings{Revision: 1, Fields: control.SettingsFields{
		Hardening: control.HardeningFields{Mode: ptr("enforce"), OutsideRequest: ptr("log")},
	}}
	current := control.ResolveSettings(scope, control.StoredSettings{Revision: 4}, stored)
	prepare := func(patch control.SettingsPatch) control.SettingsChange {
		t.Helper()
		change, err := control.PrepareSettingsPatch(patch)
		if err != nil {
			t.Fatal(err)
		}
		return change
	}

	next, err := control.ApplySettingsChange(prepare(control.SettingsPatch{
		ExpectedRevision: "4.1", Hardening: &control.HardeningFields{BlockProcessExecution: ptr(false)}, Clear: []string{"hardening.outside_request"},
	}), current)
	if err != nil {
		t.Fatal(err)
	}
	want := control.HardeningFields{Mode: ptr("enforce"), BlockProcessExecution: ptr(false)}
	if !reflect.DeepEqual(next.Hardening, want) {
		t.Fatalf("expected %+v, got %+v", want, next.Hardening)
	}

	_, err = control.ApplySettingsChange(prepare(control.SettingsPatch{ExpectedRevision: "3.1", Hardening: &control.HardeningFields{Mode: ptr("monitor")}}), current)
	var conflict control.ConflictError
	if !errors.As(err, &conflict) || conflict.Field != "/expected_revision" {
		t.Fatalf("expected a stale revision to conflict on /expected_revision, got %v", err)
	}

	_, err = control.ApplySettingsChange(prepare(control.SettingsPatch{ExpectedRevision: "4.1", Hardening: &control.HardeningFields{Mode: ptr("enforce")}, Clear: []string{"decision_model"}}), current)
	if got := problems(t, err); !reflect.DeepEqual(got, []string{" invalid"}) {
		t.Fatalf("expected a change that changes nothing to be refused, got %q", got)
	}

	// A stored value today's rules refuse makes the merged result invalid, on its own field.
	legacy := stored
	legacy.Fields.Allowlist.Entries = &[]string{"/a\tb"}
	_, err = control.ApplySettingsChange(prepare(control.SettingsPatch{ExpectedRevision: "4.1", Hardening: &control.HardeningFields{Mode: ptr("monitor")}}),
		control.ResolveSettings(scope, control.StoredSettings{Revision: 4}, legacy))
	if got := problems(t, err); !reflect.DeepEqual(got, []string{"/allowlist/entries/0 invalid_format"}) {
		t.Fatalf("expected the merged result to be validated, got %q", got)
	}
}

func TestStoredDecisionModelsAreReadLeniently(t *testing.T) {
	got := control.StoredDecisionModel([]byte(`{"enabled":true,"provider":"jev","endpoint":"https://user:pass@api.example.com/v1?api_key=leak#frag",
		"api_key":"legacy","api_key_configured":true,"timeout_ms":"slow","enabled_hooks":null,"cache_ttl_secs":5}`))
	want := control.DefaultDecisionModel()
	want.Enabled = true
	want.Endpoint = "https://api.example.com/v1"
	want.EnabledHooks = []string{}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("expected %+v, got %+v", want, got)
	}
	if plain := control.StoredDecisionModel([]byte(`{"endpoint":"http://127.0.0.1:8080/score"}`)); plain.Endpoint != "" {
		t.Fatalf("expected a non-https endpoint to be dropped, got %q", plain.Endpoint)
	}
	encoded, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	var members map[string]any
	if err := json.Unmarshal(encoded, &members); err != nil {
		t.Fatal(err)
	}
	if keys := slices.Sorted(maps.Keys(members)); len(keys) != 13 || slices.Contains(keys, "api_key") || slices.Contains(keys, "api_key_configured") {
		t.Fatalf("expected exactly the 13 decision model members, got %v", keys)
	}
}
