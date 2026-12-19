package postgres

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/storage/migrations"
)

// settingsUpgradeCase is one entry of testdata/settings_upgrade_golden.json:
// the legacy application_settings rows of one application and one of its
// environments, and the agent configs the API before the conversion generated
// from them (recorded by running that API's ResolveApplicationConfig).
type settingsUpgradeCase struct {
	Name        string                     `json:"name"`
	Application map[string]json.RawMessage `json:"application"`
	Environment map[string]json.RawMessage `json:"environment"`
	Before      struct {
		Application json.RawMessage `json:"application"`
		Environment json.RawMessage `json:"environment"`
	} `json:"before"`
}

// The conversion to protection_settings must leave every agent doing what it
// did: for each recorded case, the config generated after the upgrade reads
// the same to the Java agent and to the daemon as the config generated before
// it, at the application and at the environment. Members no agent reads
// (alert_delivery, dependency_vulnerability_policy, allowlist.mode,
// decision_model.api_key_configured) are not compared.
func TestSettingsUpgradeKeepsWhatAgentsReceive(t *testing.T) {
	body, err := os.ReadFile("testdata/settings_upgrade_golden.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []settingsUpgradeCase
	if err := json.Unmarshal(body, &cases); err != nil {
		t.Fatal(err)
	}

	db := openEmptyScratchDB(t)
	ctx := t.Context()
	all, err := migrations.List(migrations.Postgres)
	if err != nil {
		t.Fatal(err)
	}
	conversion := slices.IndexFunc(all, func(m migrations.Migration) bool {
		return strings.HasSuffix(m.Name, "_convert_application_settings_to_protection_settings.sql")
	})
	if conversion < 0 {
		t.Fatal("no migration converts application_settings")
	}
	run := func(list []migrations.Migration) {
		t.Helper()
		for _, migration := range list {
			tx, err := db.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := tx.ExecContext(ctx, migration.SQL); err != nil {
				t.Fatalf("apply %s: %v", migration.Name, err)
			}
			if err := tx.Commit(); err != nil {
				t.Fatal(err)
			}
		}
	}
	run(all[:conversion])

	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, query, args...); err != nil {
			t.Fatalf("%s: %v", query, err)
		}
	}
	exec(`INSERT INTO organizations (id, name) VALUES ($1, 'Upgrade')`, defaultOrganizationID)
	exec(`INSERT INTO users (id, organization_id, email, name, password_hash) VALUES ('usr_upgrade', $1, 'upgrade@example.com', 'Upgrade', 'x')`, defaultOrganizationID)
	scopes := make([][2]string, len(cases))
	for i, c := range cases {
		appID, envID := fmt.Sprintf("app_upgrade_%d", i), fmt.Sprintf("env_upgrade_%d", i)
		scopes[i] = [2]string{appID, envID}
		exec(`INSERT INTO applications (id, organization_id, name, secret_hash, secret_preview) VALUES ($1, $2, $3, 'x', 'x')`, appID, defaultOrganizationID, "upgrade "+strconv.Itoa(i))
		exec(`INSERT INTO environments (id, application_id, name, kind) VALUES ($1, $2, 'production', 'production')`, envID, appID)
		for scope, rows := range map[string]map[string]json.RawMessage{"": c.Application, envID: c.Environment} {
			for key, value := range rows {
				exec(`INSERT INTO application_settings (application_id, environment_id, key, value, updated_by) VALUES ($1, NULLIF($2, ''), $3, $4::jsonb, 'usr_upgrade')`,
					appID, scope, key, string(value))
			}
		}
	}

	run(all[conversion:])
	var legacy *string
	if err := db.QueryRowContext(ctx, `SELECT to_regclass('application_settings')::text`).Scan(&legacy); err != nil || legacy != nil {
		t.Fatalf("expected the legacy table to be dropped, got %v %v", legacy, err)
	}

	store := NewStore(db, time.Now)
	for i, c := range cases {
		t.Run(c.Name, func(t *testing.T) {
			for _, scope := range []struct {
				name   string
				envID  string
				before json.RawMessage
			}{
				{"application", "", c.Before.Application},
				{"environment", scopes[i][1], c.Before.Environment},
			} {
				config, err := store.ResolveApplicationConfig(ctx, scopes[i][0], scope.envID)
				if err != nil {
					t.Fatalf("%s: %v", scope.name, err)
				}
				after, err := json.Marshal(config)
				if err != nil {
					t.Fatal(err)
				}
				if want, got := agentReading(t, scope.before), agentReading(t, after); !reflect.DeepEqual(want, got) {
					t.Errorf("%s: agents read the upgraded config differently\nbefore: %+v\n after: %+v\n config: %s", scope.name, want, got, after)
				}
				if mode := config.Hardening.Mode; mode != "monitor" && mode != "enforce" {
					t.Errorf("%s: hardening.mode %q is not typed", scope.name, mode)
				}
				if outside := config.Hardening.OutsideRequest; outside != "block" && outside != "log" {
					t.Errorf("%s: hardening.outside_request %q is not typed", scope.name, outside)
				}
			}
		})
	}
}

// agentsRead is what the agents take from a policy's config.
type agentsRead struct {
	// The Java agent (AgentPolicy.PolicyConfig.from).
	AllowlistEnabled      bool
	AllowlistEntries      []string
	Enforces              bool
	BlockReflectionAbuse  bool
	BlockProcessExecution bool
	PermitsOutsideBlock   bool
	// The daemon: whether the cloud says outside_request log
	// (OutsideRequest::of_policy), and the decision model patch it applies
	// over the host's configuration (absent: the host's own; "rejected": the
	// patch does not decode).
	OutsideRequestLog bool
	DecisionModel     string
}

func agentReading(t *testing.T, raw json.RawMessage) agentsRead {
	t.Helper()
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var config any
	if err := decoder.Decode(&config); err != nil {
		t.Fatal(err)
	}
	object := func(value any) map[string]any {
		if m, ok := value.(map[string]any); ok {
			return m
		}
		return map[string]any{}
	}
	trim := func(s string) string { return strings.TrimFunc(s, func(r rune) bool { return r <= ' ' }) }
	boolField := func(m map[string]any, name string) bool {
		switch v := m[name].(type) {
		case bool:
			return v
		case string:
			return strings.EqualFold(trim(v), "true")
		}
		return false
	}
	// String.valueOf of what SimpleJson parsed: integers are Longs.
	javaString := func(value any) string {
		switch v := value.(type) {
		case string:
			return v
		case bool:
			return strconv.FormatBool(v)
		case json.Number:
			if n, err := v.Int64(); err == nil {
				return strconv.FormatInt(n, 10)
			}
			return "<double " + v.String() + ">"
		}
		return fmt.Sprintf("<%T>", value)
	}
	cfg := object(config)
	allowlist, hardening := object(cfg["allowlist"]), object(cfg["hardening"])
	read := agentsRead{
		AllowlistEnabled:      boolField(allowlist, "enabled"),
		AllowlistEntries:      []string{},
		BlockReflectionAbuse:  boolField(hardening, "block_reflection_abuse"),
		BlockProcessExecution: boolField(hardening, "block_process_execution"),
	}
	if items, ok := allowlist["entries"].([]any); ok {
		for _, item := range items {
			if item != nil && trim(javaString(item)) != "" {
				read.AllowlistEntries = append(read.AllowlistEntries, javaString(item))
			}
		}
	}
	if mode, present := hardening["mode"]; present && mode != nil {
		read.Enforces = strings.EqualFold(javaString(mode), "enforce")
	}
	outside, isString := hardening["outside_request"].(string)
	saysLog := isString && strings.ToLower(trim(outside)) == "log"
	read.PermitsOutsideBlock = !saysLog
	read.OutsideRequestLog = saysLog

	model, present := cfg["decision_model"]
	if !present {
		read.DecisionModel = "absent"
		return read
	}
	read.DecisionModel = daemonDecisionPatch(t, model)
	return read
}

// daemonDecisionPatch decodes a cloud decision model as the daemon's
// DecisionModelPatch does: members matched by exact name, unknown members
// ignored, any member of the wrong type rejects the whole patch. api_key and
// clear_api_key are left out: the daemon never takes credentials from the
// cloud.
func daemonDecisionPatch(t *testing.T, model any) string {
	t.Helper()
	encoded, err := json.Marshal(model)
	if err != nil {
		t.Fatal(err)
	}
	var members map[string]json.RawMessage
	if err := json.Unmarshal(encoded, &members); err != nil {
		return "rejected"
	}
	var patch struct {
		Enabled           *bool
		Provider          *string
		Endpoint          *string
		Model             *string
		BlockThreshold    *float64
		LogThreshold      *float64
		TimeoutMs         *uint64
		FailMode          *string
		TriggerMode       *string
		RequireSuspicious *bool
		EnabledHooks      *[]string
		URIAllowlist      *[]string
		URIExcludelist    *[]string
		CacheTTLSecs      *uint64
		CacheMaxEntries   *uint64
	}
	for name, target := range map[string]any{
		"enabled": &patch.Enabled, "provider": &patch.Provider, "endpoint": &patch.Endpoint, "model": &patch.Model,
		"block_threshold": &patch.BlockThreshold, "log_threshold": &patch.LogThreshold, "timeout_ms": &patch.TimeoutMs,
		"fail_mode": &patch.FailMode, "trigger_mode": &patch.TriggerMode, "require_suspicious": &patch.RequireSuspicious,
		"enabled_hooks": &patch.EnabledHooks, "uri_allowlist": &patch.URIAllowlist, "uri_excludelist": &patch.URIExcludelist,
		"cache_ttl_secs": &patch.CacheTTLSecs, "cache_max_entries": &patch.CacheMaxEntries,
	} {
		if value, present := members[name]; present && json.Unmarshal(value, target) != nil {
			return "rejected"
		}
	}
	out, err := json.Marshal(patch)
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}
