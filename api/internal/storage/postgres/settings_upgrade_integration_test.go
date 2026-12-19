package postgres

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/ohmyrasp/control-plane/internal/storage/migrations"
)

// legacySettings is a scratch schema migrated up to just before the conversion
// of application_settings, with an organization and a user, for tests that
// write legacy rows and then convert them.
type legacySettings struct {
	t          *testing.T
	db         *sql.DB
	conversion migrations.Migration
}

func newLegacySettings(t *testing.T) *legacySettings {
	t.Helper()
	db := openEmptyScratchDB(t)
	before, conversion := settingsConversion(t)
	applyEach(t, db, before...)
	l := &legacySettings{t: t, db: db, conversion: conversion}
	l.exec(`INSERT INTO organizations (id, name) VALUES ($1, 'Upgrade')`, defaultOrganizationID)
	l.exec(`INSERT INTO users (id, organization_id, email, name, password_hash) VALUES ('usr_upgrade', $1, 'upgrade@example.com', 'Upgrade', 'x')`, defaultOrganizationID)
	return l
}

func (l *legacySettings) exec(query string, args ...any) {
	l.t.Helper()
	if _, err := l.db.ExecContext(l.t.Context(), query, args...); err != nil {
		l.t.Fatalf("%s: %v", query, err)
	}
}

// addApplication creates an application with one environment, id and env_id.
func (l *legacySettings) addApplication(id, envID string) {
	l.t.Helper()
	l.exec(`INSERT INTO applications (id, organization_id, name, secret_hash, secret_preview) VALUES ($1, $2, $1, 'x', 'x')`, id, defaultOrganizationID)
	l.exec(`INSERT INTO environments (id, application_id, name, kind) VALUES ($1, $2, 'production', 'production')`, envID, id)
}

// addRow writes one legacy setting at the application, or at an environment.
func (l *legacySettings) addRow(appID, envID, key string, value json.RawMessage) {
	l.t.Helper()
	l.exec(`INSERT INTO application_settings (application_id, environment_id, key, value, updated_by) VALUES ($1, NULLIF($2, ''), $3, $4::jsonb, 'usr_upgrade')`,
		appID, envID, key, string(value))
}

func (l *legacySettings) convert() {
	l.t.Helper()
	applyEach(l.t, l.db, l.conversion)
}

func (l *legacySettings) scalar(query string, args ...any) string {
	l.t.Helper()
	var out sql.NullString
	if err := l.db.QueryRowContext(l.t.Context(), query, args...).Scan(&out); err != nil {
		l.t.Fatalf("%s: %v", query, err)
	}
	return out.String
}

// What the real agents made of the config the API generated before the
// conversion, recorded for every case by testdata/settings_upgrade/generate.sh:
// the Java agent's AgentPolicy (JDK 25) and the daemon's decision broker, run
// on the policy document the old API's config would have been served in.
type javaReading struct {
	Rejected              string          `json:"rejected"`
	AllowlistEnabled      bool            `json:"allowlist_enabled"`
	AllowlistEntries      []string        `json:"allowlist_entries"`
	Enforces              bool            `json:"enforces"`
	BlockReflectionAbuse  bool            `json:"block_reflection_abuse"`
	BlockProcessExecution bool            `json:"block_process_execution"`
	PermitsOutsideBlock   bool            `json:"permits_outside_request_block"`
	Allowlisted           map[string]bool `json:"allowlisted"`
}

type daemonReading struct {
	OutsideRequest *string `json:"outside_request"`
	DecisionModel  struct {
		Present       bool               `json:"present"`
		DecodeError   string             `json:"decode_error"`
		Patch         map[string]any     `json:"patch"`
		RefusedByHost map[string]*string `json:"refused_by_host"`
	} `json:"decision_model"`
}

type settingsUpgradeCase struct {
	Name        string                     `json:"name"`
	Application map[string]json.RawMessage `json:"application"`
	Environment map[string]json.RawMessage `json:"environment"`
	// Skipped names the scopes whose decision model the daemon refused before
	// and the conversion therefore leaves unconfigured.
	Skipped []string `json:"skipped"`
	Agents  map[string]struct {
		Java   javaReading   `json:"java"`
		Daemon daemonReading `json:"daemon"`
	} `json:"agents"`
}

// decisionModelMembers are the members of a decision model the daemon takes
// from a cloud policy.
var decisionModelMembers = []string{"enabled", "provider", "endpoint", "model", "block_threshold", "log_threshold", "timeout_ms",
	"fail_mode", "trigger_mode", "require_suspicious", "enabled_hooks", "uri_allowlist", "uri_excludelist"}

// afterJavaRefused is what the conversion makes of an integer a Java long
// cannot hold, in a policy the old API sent: the agents then refused the whole
// policy (NumberFormatException), so no reading of the old config exists to
// keep. The entry is written as the Java double it is.
var afterJavaRefused = map[string][]string{
	"allowlist integer beyond a Java long (the agent refuses the whole policy)": {"1.0E19", "/x"},
}

// The conversion to protection_settings must leave every agent doing what it
// did. For each recorded case, the config the API generates after the upgrade
// is read the way the Java agent reads it, and matched against the requests
// the real agent was asked about, and against what the real Java agent held
// before; the decision model is compared with the members the real daemon
// decoded before, or, where the daemon refused the model before, must be gone
// and accounted for in the audit log. Credentials must not be left in what is
// stored.
func TestSettingsUpgradeKeepsWhatAgentsReceive(t *testing.T) {
	body, err := os.ReadFile("testdata/settings_upgrade_golden.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []settingsUpgradeCase
	if err := json.Unmarshal(body, &cases); err != nil {
		t.Fatal(err)
	}
	if len(cases) < 80 {
		t.Fatalf("only %d cases in the golden file", len(cases))
	}

	legacy := newLegacySettings(t)
	ids := make([][2]string, len(cases))
	for i, c := range cases {
		app, env := fmt.Sprintf("app_upgrade_%d", i), fmt.Sprintf("env_upgrade_%d", i)
		ids[i] = [2]string{app, env}
		legacy.addApplication(app, env)
		for _, scope := range []struct {
			envID string
			rows  map[string]json.RawMessage
		}{{"", c.Application}, {env, c.Environment}} {
			for key, value := range scope.rows {
				legacy.addRow(app, scope.envID, key, value)
			}
		}
	}
	legacy.convert()
	if table := legacy.scalar(`SELECT to_regclass('application_settings')::text`); table != "" {
		t.Fatalf("expected the legacy table to be dropped, got %q", table)
	}

	store := NewStore(legacy.db, time.Now)
	for i, c := range cases {
		t.Run(c.Name, func(t *testing.T) {
			skipped := func(scope string) bool { return slices.Contains(c.Skipped, scope) }
			hasOwnModel := func(rows map[string]json.RawMessage) bool {
				return len(rows["protection.decision_model"]) > 0 && string(rows["protection.decision_model"]) != "null"
			}
			for _, scope := range []struct {
				name  string
				envID string
				// Whether the model this scope reads is one the conversion
				// left out: its own, or the application's it inherits.
				modelDropped bool
			}{
				{"application", "", skipped("application")},
				{"environment", ids[i][1], skipped("environment") || (skipped("application") && !hasOwnModel(c.Environment))},
			} {
				reading := c.Agents[scope.name]
				config, err := store.ResolveApplicationConfig(t.Context(), ids[i][0], scope.envID)
				if err != nil {
					t.Fatalf("%s: %v", scope.name, err)
				}
				encoded, err := json.Marshal(config)
				if err != nil {
					t.Fatal(err)
				}
				after := readConfig(t, encoded)

				if reading.Java.Rejected != "" {
					want, ok := afterJavaRefused[c.Name]
					if !ok {
						t.Fatalf("%s: the Java agent refused the old config (%s) and no expectation says what it holds now", scope.name, reading.Java.Rejected)
					}
					if !slices.Equal(after.entries, want) {
						t.Errorf("%s: allowlist entries after the upgrade are %q, expected %q", scope.name, after.entries, want)
					}
				} else {
					got := after.javaReading(reading.Java.Allowlisted)
					if !reflect.DeepEqual(got, reading.Java) {
						t.Errorf("%s: the Java agent reads the upgraded config differently\nbefore: %+v\n after: %+v\nconfig: %s", scope.name, reading.Java, got, encoded)
					}
				}
				// Only a cloud "log" changes what the daemon applies
				// (AgentControl: cloud == Log, else the host's own), so a
				// "block" the conversion writes where the old API sent a word
				// nobody accepts is the same to it.
				if want, got := isLog(reading.Daemon.OutsideRequest), isLog(after.daemonOutsideRequest()); want != got {
					t.Errorf("%s: the daemon reads outside_request %v after the upgrade, it read %v before", scope.name, deref(after.daemonOutsideRequest()), deref(reading.Daemon.OutsideRequest))
				}

				model := reading.Daemon.DecisionModel
				if scope.modelDropped {
					if model.DecodeError == "" && !refusedByEveryHost(model.RefusedByHost) {
						t.Errorf("%s: the conversion left out a decision model the daemon accepted", scope.name)
					}
					continue
				}
				if model.DecodeError != "" {
					t.Errorf("%s: the daemon could not decode the old model (%s) and the conversion kept it", scope.name, model.DecodeError)
				}
				if !model.Present {
					if after.decisionModel != nil {
						t.Errorf("%s: the old config had no decision model, the upgraded one has %v", scope.name, after.decisionModel)
					}
					continue
				}
				if !reflect.DeepEqual(after.decisionModel, model.Patch) {
					t.Errorf("%s: the daemon decodes the upgraded decision model differently\nbefore: %v\n after: %v", scope.name, model.Patch, after.decisionModel)
				}
			}
		})
	}

	// The case the review named, in plain terms: the Java agent matches a
	// request for /p/8080.0 against an allowlist entry that was the number
	// 8080, and does not match /p/8080.
	i := slices.IndexFunc(cases, func(c settingsUpgradeCase) bool { return c.Name == "allowlist entries of other JSON types" })
	if probes := cases[i].Agents["application"].Java.Allowlisted; !probes["/p/8080.0"] || probes["/p/8080"] {
		t.Errorf("the Java agent no longer matches the number 8080 the way the golden file says: %v", probes)
	}

	// Every model left out is accounted for in the audit log, once, with
	// where it was and why, and without anything the model held.
	rows, err := legacy.db.QueryContext(t.Context(), `SELECT resource, coalesce(actor_id, ''), details::text FROM audit_logs WHERE action = 'settings.migration_skipped'`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	logged := map[string]string{}
	for rows.Next() {
		var resource, actor, details string
		if err := rows.Scan(&resource, &actor, &details); err != nil {
			t.Fatal(err)
		}
		if actor != "" {
			t.Errorf("a migration audit row names the actor %q", actor)
		}
		var d struct {
			Scope, EnvironmentID, Setting, Reason string
		}
		decoder := json.NewDecoder(strings.NewReader(details))
		var raw map[string]string
		if err := decoder.Decode(&raw); err != nil {
			t.Fatalf("audit details %s: %v", details, err)
		}
		d.Scope, d.EnvironmentID, d.Setting, d.Reason = raw["scope"], raw["environment_id"], raw["setting"], raw["reason"]
		if d.Setting != "decision_model" || d.Reason == "" || len(raw) != 4 {
			t.Errorf("unexpected migration audit details %s", details)
		}
		key := resource + "/" + d.Scope
		if d.Scope == "environment" {
			key += "/" + d.EnvironmentID
		}
		if _, twice := logged[key]; twice {
			t.Errorf("%s is in the audit log twice", key)
		}
		logged[key] = d.Reason
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	var want []string
	for i, c := range cases {
		for _, scope := range c.Skipped {
			key := ids[i][0] + "/" + scope
			if scope == "environment" {
				key += "/" + ids[i][1]
			}
			want = append(want, key)
		}
	}
	var got []string
	for key := range logged {
		got = append(got, key)
	}
	sort.Strings(want)
	sort.Strings(got)
	if !slices.Equal(want, got) {
		t.Errorf("audit rows for the models left out\nwant %v\n got %v", want, got)
	}
	if len(want) < 20 {
		t.Errorf("only %d cases leave a decision model out", len(want))
	}

	// What is stored, looked at directly: no credential anywhere, and the
	// endpoints as the API handed them to agents.
	if leaked := legacy.scalar(`SELECT count(*)::text FROM protection_settings WHERE decision_model::text ~* 'S3CR3T|sk-legacy|api_key|user:pass|token=|frag'`); leaked != "0" {
		t.Errorf("%s converted decision models still hold credentials", leaked)
	}
	if leaked := legacy.scalar(`SELECT count(*)::text FROM protection_settings WHERE decision_model ->> 'endpoint' ~ '[@?#]'`); leaked != "0" {
		t.Errorf("%s stored endpoints hold userinfo, a query or a fragment", leaked)
	}
	if leaked := legacy.scalar(`SELECT count(*)::text FROM audit_logs WHERE details::text ~* 'S3CR3T|sk-legacy|pass@|token='`); leaked != "0" {
		t.Errorf("%s audit rows hold credentials", leaked)
	}
	for name, endpoint := range map[string]string{
		"decision model at both scopes, the environment's carrying a legacy api_key and endpoint credentials": "https://llm.example.com/v1/chat",
		"endpoint with credentials, query and fragment":                                                       "https://llm.example.com:8443/v1/chat",
		"endpoint with an at sign in its credentials":                                                         "https://llm.example.com/v1",
		"endpoint with a user name only":                                                                      "https://llm.example.com/v1",
	} {
		i := slices.IndexFunc(cases, func(c settingsUpgradeCase) bool { return c.Name == name })
		if i < 0 {
			t.Fatalf("no case %q", name)
		}
		scope := `environment_id IS NULL`
		if _, ok := cases[i].Environment["protection.decision_model"]; ok {
			scope = `environment_id = '` + ids[i][1] + `'`
		}
		if got := legacy.scalar(`SELECT decision_model ->> 'endpoint' FROM protection_settings WHERE application_id = $1 AND `+scope, ids[i][0]); got != endpoint {
			t.Errorf("%s: the stored endpoint is %q, expected %q", name, got, endpoint)
		}
	}

	// The editor of the legacy rows is kept.
	if unattributed := legacy.scalar(`SELECT count(*)::text FROM protection_settings WHERE updated_by IS DISTINCT FROM 'usr_upgrade' OR updated_by_email IS DISTINCT FROM 'upgrade@example.com'`); unattributed != "0" {
		t.Errorf("%s converted rows lost their editor", unattributed)
	}
}

func isLog(s *string) bool { return s != nil && *s == "log" }

func deref(s *string) string {
	if s == nil {
		return "nothing"
	}
	return *s
}

func refusedByEveryHost(byHost map[string]*string) bool {
	if len(byHost) == 0 {
		return false
	}
	for _, reason := range byHost {
		if reason == nil {
			return false
		}
	}
	return true
}

// agentConfig is a generated config as the agents read it.
type agentConfig struct {
	allowlistEnabled bool
	entries          []string
	hardening        map[string]any
	decisionModel    map[string]any
}

func readConfig(t *testing.T, raw []byte) agentConfig {
	t.Helper()
	var config struct {
		Allowlist     map[string]any `json:"allowlist"`
		Hardening     map[string]any `json:"hardening"`
		DecisionModel map[string]any `json:"decision_model"`
	}
	if err := json.Unmarshal(raw, &config); err != nil {
		t.Fatal(err)
	}
	read := agentConfig{hardening: config.Hardening, decisionModel: config.DecisionModel, entries: []string{}}
	read.allowlistEnabled, _ = config.Allowlist["enabled"].(bool)
	items, _ := config.Allowlist["entries"].([]any)
	for _, item := range items {
		// The agents hold what a JSON string holds as it is; every other type
		// would be read as the Java value it parses to, which is what the
		// conversion has already turned entries into.
		entry, ok := item.(string)
		if !ok {
			t.Fatalf("allowlist entry %v is a %T, not a string", item, item)
		}
		read.entries = append(read.entries, entry)
	}
	for name, member := range config.DecisionModel {
		if !slices.Contains(decisionModelMembers, name) || member == nil {
			t.Fatalf("decision model member %q (%v) is not one the daemon takes from a cloud policy", name, member)
		}
	}
	return read
}

// javaReading is what the Java agent holds and does for this config
// (AgentPolicy.PolicyConfig.from and allowlisted), for requests to the probes.
func (c agentConfig) javaReading(probes map[string]bool) javaReading {
	read := javaReading{
		AllowlistEnabled:      c.allowlistEnabled,
		AllowlistEntries:      []string{},
		BlockReflectionAbuse:  c.hardening["block_reflection_abuse"] == true,
		BlockProcessExecution: c.hardening["block_process_execution"] == true,
		Allowlisted:           map[string]bool{},
	}
	for _, entry := range c.entries {
		if !javaBlank(entry) {
			read.AllowlistEntries = append(read.AllowlistEntries, entry)
		}
	}
	mode, _ := c.hardening["mode"].(string)
	read.Enforces = strings.EqualFold(mode, "enforce")
	outside := c.daemonOutsideRequest()
	read.PermitsOutsideBlock = outside == nil || *outside != "log"
	for probe := range probes {
		read.Allowlisted[probe] = read.AllowlistEnabled && len(read.AllowlistEntries) > 0 && slices.ContainsFunc(read.AllowlistEntries, func(entry string) bool {
			return javaAllowlistMatches(entry, probe)
		})
	}
	return read
}

// daemonOutsideRequest is OutsideRequest::parse of hardening.outside_request.
func (c agentConfig) daemonOutsideRequest() *string {
	word, ok := c.hardening["outside_request"].(string)
	if !ok {
		return nil
	}
	switch word = strings.ToLower(strings.TrimFunc(word, func(r rune) bool { return r <= ' ' })); word {
	case "block", "log":
		return &word
	}
	return nil
}

// javaAllowlistMatches is AgentPolicy.PolicyConfig.matches for a request
// without a query string.
func javaAllowlistMatches(entry, value string) bool {
	normalize := func(s string) string {
		return strings.ToLower(strings.TrimFunc(s, func(r rune) bool { return r <= ' ' }))
	}
	pattern, candidate := normalize(entry), normalize(value)
	if javaBlank(pattern) || javaBlank(candidate) {
		return false
	}
	if before, ok := strings.CutSuffix(pattern, "*"); ok {
		return strings.HasPrefix(candidate, before)
	}
	return candidate == pattern || strings.Contains(candidate, pattern)
}

// javaBlank is String.isBlank: Character.isWhitespace for every character,
// which leaves out the no-break spaces and counts the separators of the
// ASCII control range.
func javaBlank(s string) bool {
	return strings.TrimFunc(s, func(r rune) bool {
		switch r {
		case '\u00a0', '\u2007', '\u202f':
			return false
		case '\t', '\n', '\u000b', '\f', '\r', '\u001c', '\u001d', '\u001e', '\u001f':
			return true
		}
		return unicode.In(r, unicode.Zs, unicode.Zl, unicode.Zp)
	}) == ""
}
