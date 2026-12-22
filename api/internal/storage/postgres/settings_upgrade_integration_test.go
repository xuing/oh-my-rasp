package postgres

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/ohmyrasp/control-plane/internal/storage/migrations"
	"github.com/ohmyrasp/control-plane/internal/storage/migrations/legacysettings"
	"github.com/ohmyrasp/control-plane/internal/storage/migrations/preflight"
)

// legacyOrganizationID is the one organization a schema held before the
// installation became the tenant (migration
// make_the_installation_the_tenant).
const legacyOrganizationID = "org_default"

// legacySettings is a scratch schema migrated by the runner up to just before
// the conversion of application_settings, with an organization and a user,
// for tests that write legacy rows and then convert them.
type legacySettings struct {
	t   *testing.T
	db  *sql.DB
	dsn string
}

// newLegacySettings opens the schema with the given session settings
// ("&name=value" pairs, which every connection of the DSN takes, the runner's
// included).
func newLegacySettings(t *testing.T, session string) *legacySettings {
	t.Helper()
	_, dsn := openScratchSchema(t, false)
	dsn += session
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := migrations.ApplyPostgresUpTo(t.Context(), db, settingsConversionVersion(t)-1); err != nil {
		t.Fatalf("migrate up to the settings conversion: %v", err)
	}
	l := &legacySettings{t: t, db: db, dsn: dsn}
	l.exec(`INSERT INTO organizations (id, name) VALUES ($1, 'Upgrade')`, legacyOrganizationID)
	l.exec(`INSERT INTO users (id, organization_id, email, name, password_hash) VALUES ('usr_upgrade', $1, 'upgrade@example.com', 'Upgrade', 'x')`, legacyOrganizationID)
	return l
}

// settingsConversionVersion is the version of the migration that converts
// application_settings.
func settingsConversionVersion(t *testing.T) int {
	t.Helper()
	all, err := migrations.List(migrations.Postgres)
	if err != nil {
		t.Fatal(err)
	}
	at := slices.IndexFunc(all, func(m migrations.Migration) bool {
		return strings.HasSuffix(m.Name, "_convert_application_settings_to_protection_settings.sql")
	})
	if at < 0 || all[at].Step == nil {
		t.Fatal("no migration with a Go step converts application_settings")
	}
	return all[at].Version
}

func (l *legacySettings) exec(query string, args ...any) {
	l.t.Helper()
	if _, err := l.db.ExecContext(l.t.Context(), query, args...); err != nil {
		l.t.Fatalf("%s: %v", query, err)
	}
}

// addApplication creates an application with one environment, id and envID.
func (l *legacySettings) addApplication(id, envID string) {
	l.t.Helper()
	l.exec(`INSERT INTO applications (id, organization_id, name, secret_hash, secret_preview) VALUES ($1, $2, $1, 'x', 'x')`, id, legacyOrganizationID)
	l.exec(`INSERT INTO environments (id, application_id, name, kind) VALUES ($1, $2, 'production', 'production')`, envID, id)
}

// addRow writes one legacy setting at the application, or at an environment.
func (l *legacySettings) addRow(appID, envID, key string, value json.RawMessage) {
	l.t.Helper()
	l.exec(`INSERT INTO application_settings (application_id, environment_id, key, value, updated_by) VALUES ($1, NULLIF($2, ''), $3, $4::jsonb, 'usr_upgrade')`,
		appID, envID, key, string(value))
}

// convert runs the conversion migration as the runner does.
func (l *legacySettings) convert() {
	l.t.Helper()
	if err := migrations.ApplyPostgresUpTo(l.t.Context(), l.db, settingsConversionVersion(l.t)); err != nil {
		l.t.Fatalf("convert: %v", err)
	}
}

func (l *legacySettings) scalar(query string, args ...any) string {
	l.t.Helper()
	var out sql.NullString
	if err := l.db.QueryRowContext(l.t.Context(), query, args...).Scan(&out); err != nil {
		l.t.Fatalf("%s: %v", query, err)
	}
	return out.String
}

// skippedRow is a settings.migration_skipped audit row, keyed the way the
// golden cases name what they expect skipped.
type skippedRow struct {
	key    string // resource/scope[/environment]/setting
	reason string
}

func (l *legacySettings) skippedRows() []skippedRow {
	l.t.Helper()
	rows, err := l.db.QueryContext(l.t.Context(), `SELECT resource, coalesce(actor_id, ''), details::text FROM audit_logs WHERE action = 'settings.migration_skipped' ORDER BY resource, details::text`)
	if err != nil {
		l.t.Fatal(err)
	}
	defer rows.Close()
	var out []skippedRow
	for rows.Next() {
		var resource, actor, details string
		if err := rows.Scan(&resource, &actor, &details); err != nil {
			l.t.Fatal(err)
		}
		if actor != "" {
			l.t.Errorf("a migration audit row names the actor %q", actor)
		}
		var d map[string]string
		if err := json.Unmarshal([]byte(details), &d); err != nil {
			l.t.Fatalf("audit details: %v", err)
		}
		if len(d) != 4 || d["reason"] == "" || d["setting"] == "" {
			l.t.Errorf("audit details hold %d members, setting %q and reason %q: expected scope, environment_id, setting and a reason", len(d), d["setting"], d["reason"])
		}
		key := resource + "/" + d["scope"]
		if d["scope"] == "environment" {
			key += "/" + d["environment_id"]
		}
		out = append(out, skippedRow{key: key + "/" + d["setting"], reason: d["reason"]})
	}
	if err := rows.Err(); err != nil {
		l.t.Fatal(err)
	}
	return out
}

// credentialCanaries are the credentials the golden cases and this test seed:
// in API keys, and in endpoints' userinfo, queries and fragments.
const credentialCanaries = `S3CR3T|sk-legacy|user:pass|token=|#frag`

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
		Present     bool           `json:"present"`
		DecodeError string         `json:"decode_error"`
		Patch       map[string]any `json:"patch"`
	} `json:"decision_model"`
}

type settingsUpgradeCase struct {
	Name        string                     `json:"name"`
	Application map[string]json.RawMessage `json:"application"`
	Environment map[string]json.RawMessage `json:"environment"`
	// Skipped names the legacy rows outside the input domain:
	// "<scope>/<key>". The upgrade refuses those agents read, and leaves the
	// others out and audits them.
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
// did, for every legacy row some release could have written. For each
// recorded case, the config the API generates after the upgrade is read the
// way the Java agent reads it and matched against what the real Java agent
// held before, and the decision model is compared with the members the real
// daemon decoded before. A row no release could have written refuses the
// upgrade, named, until the operator deletes it: its scope then has exactly
// what it inherits. A row no agent read is left out, and the audit log says
// where and why. Credentials are gone from every table. The whole run is
// repeated with a session that prints doubles with fewer digits, which must
// change nothing.
func TestSettingsUpgradeKeepsWhatAgentsReceive(t *testing.T) {
	body, err := os.ReadFile("testdata/settings_upgrade_golden.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []settingsUpgradeCase
	if err := json.Unmarshal(body, &cases); err != nil {
		t.Fatal(err)
	}
	if len(cases) < 110 {
		t.Fatalf("only %d cases in the golden file", len(cases))
	}
	for _, session := range []struct{ name, params string }{
		{"default session", ""},
		{"extra_float_digits=0", "&extra_float_digits=0"},
	} {
		t.Run(session.name, func(t *testing.T) { checkSettingsUpgrade(t, cases, session.params) })
	}
}

func checkSettingsUpgrade(t *testing.T, cases []settingsUpgradeCase, session string) {
	legacy := newLegacySettings(t, session)
	ids := make([][2]string, len(cases))
	for i, c := range cases {
		app, env := fmt.Sprintf("app_upgrade_%d", i), fmt.Sprintf("env_upgrade_%d", i)
		ids[i] = [2]string{app, env}
		legacy.addApplication(app, env)
		for key, value := range c.Application {
			legacy.addRow(app, "", key, value)
		}
		for key, value := range c.Environment {
			legacy.addRow(app, env, key, value)
		}
	}
	// A system setting under an application-scoped key, as alpha.1 and
	// earlier stored any key: hidden from every read since, and holding an API
	// key.
	legacy.exec(`INSERT INTO system_settings (key, value) VALUES ('protection.decision_model', '{"api_key":"sk-legacy-system","endpoint":"https://user:pass@llm.example.com/v1?token=S3CR3T"}'), (' Protection.Hardening ', '{"mode":"enforce"}'), ('server.public_url', '{"url":""}')`)
	// The upgrade is refused for the rows outside the domain that agents
	// read, each named, and writes nothing.
	refusals, err := legacysettings.Check(t.Context(), legacy.db)
	if err != nil {
		t.Fatal(err)
	}
	var refused preflight.Refused
	if err := migrations.ApplyPostgresUpTo(t.Context(), legacy.db, settingsConversionVersion(t)); !errors.As(err, &refused) || !slices.Equal(refused, refusals) {
		t.Fatalf("the conversion must refuse what its check reports, %d rows, got %v", len(refusals), err)
	}
	var named []string
	for _, refusal := range refusals {
		named = append(named, refusal.Subject)
	}
	// The operator deletes them, which leaves their scopes inheriting.
	var outside, left []string
	for i, c := range cases {
		for _, skipped := range c.Skipped {
			scope, key, _ := strings.Cut(skipped, "/")
			subject, env, at := "setting "+key+" of application "+ids[i][0], "", ids[i][0]+"/"+scope
			if scope == "environment" {
				env = ids[i][1]
				subject, at = "setting "+key+" of environment "+env+" (application "+ids[i][0]+")", at+"/"+env
			}
			if !slices.Contains([]string{"protection.allowlist", "protection.hardening", "protection.decision_model"}, key) {
				left = append(left, at+"/"+key)
				continue
			}
			outside = append(outside, subject)
			legacy.exec(`DELETE FROM application_settings WHERE application_id = $1 AND environment_id IS NOT DISTINCT FROM NULLIF($2, '') AND key = $3`, ids[i][0], env, key)
		}
	}
	if missing, unexpected := setDifference(outside, named), setDifference(named, outside); len(missing)+len(unexpected) > 0 || len(outside) != len(named) {
		t.Fatalf("%d rows refused, %d expected\nmissing %q\nunexpected %q", len(named), len(outside), missing, unexpected)
	}
	if len(outside) < 70 {
		t.Errorf("only %d rows are refused", len(outside))
	}
	legacy.convert()
	// The case the review named, in plain terms: the Java agent matches a
	// request for /p/8080.0 against an allowlist entry that was the number
	// 8080, and does not match /p/8080.
	i := slices.IndexFunc(cases, func(c settingsUpgradeCase) bool { return c.Name == "allowlist entries of other JSON types" })
	if probes := cases[i].Agents["application"].Java.Allowlisted; !probes["/p/8080.0"] || probes["/p/8080"] {
		t.Errorf("the Java agent no longer matches the number 8080 the way the golden file says: %v", probes)
	}
	// And the endpoints of the review's sanitizer table, as url.Parse
	// re-spelled them for agents.
	for name, endpoint := range map[string]string{
		"endpoint with a space in its path (agents received it escaped)":          "https://scorer.example.com/a%20b",
		"endpoint with a host outside ASCII (agents received it percent-encoded)": "https://%E4%BE%8B%E3%81%88.example/score",
		"endpoint with an escaped slash and a space in its path":                  "https://scorer.example.com/a/b/c%20d",
		"endpoint with an escaped slash in its path":                              "https://scorer.example.com/a%2Fb/c",
		"endpoint with a port past 65535":                                         "https://scorer.example.com:65536/score",
	} {
		i := slices.IndexFunc(cases, func(c settingsUpgradeCase) bool { return c.Name == name })
		if i < 0 {
			t.Fatalf("no case %q", name)
		}
		if got := legacy.scalar(`SELECT decision_model ->> 'endpoint' FROM protection_settings WHERE application_id = $1 AND environment_id IS NULL`, ids[i][0]); got != endpoint {
			t.Errorf("%s: the stored endpoint is %q, expected %q", name, got, endpoint)
		}
	}

	// Every row left out is in the audit log once, with where it was and why,
	// and nothing it held; so are the system settings removed.
	want := append(left, " Protection.Hardening /system/ Protection.Hardening ", "protection.decision_model/system/protection.decision_model")
	var got []string
	for _, row := range legacy.skippedRows() {
		got = append(got, row.key)
	}
	if missing, unexpected := setDifference(want, got), setDifference(got, want); len(missing)+len(unexpected) > 0 || len(want) != len(got) {
		t.Errorf("audit rows for the rows left out: %d expected, %d logged\nmissing %q\nunexpected %q", len(want), len(got), missing, unexpected)
	}
	if kept := legacy.scalar(`SELECT string_agg(key, ',' ORDER BY key) FROM system_settings`); kept != "server.public_url" {
		t.Errorf("system settings after the upgrade: %s", kept)
	}

	// No credential anywhere: the legacy table is kept for replicas of an
	// older release, so its decision models are scrubbed too.
	for _, table := range []string{"application_settings", "system_settings", "protection_settings", "audit_logs"} {
		if leaked := legacy.scalar(`SELECT count(*)::text FROM `+table+` AS t WHERE t::text ~* $1`, credentialCanaries); leaked != "0" {
			t.Errorf("%s rows of %s still hold a credential", leaked, table)
		}
	}
	if leaked := legacy.scalar(`SELECT count(*)::text FROM protection_settings WHERE decision_model ->> 'endpoint' ~ '[@?#]'`); leaked != "0" {
		t.Errorf("%s stored endpoints hold userinfo, a query or a fragment", leaked)
	}

	// The editor of the legacy rows is kept.
	if unattributed := legacy.scalar(`SELECT count(*)::text FROM protection_settings WHERE updated_by IS DISTINCT FROM 'usr_upgrade' OR updated_by_email IS DISTINCT FROM 'upgrade@example.com'`); unattributed != "0" {
		t.Errorf("%s converted rows lost their editor", unattributed)
	}

	// What agents receive is read through the store, which runs on a schema
	// migrated all the way: what the conversion wrote must reach them through
	// every migration after it.
	if err := migrations.Upgrade(t.Context(), migrations.Stores{Postgres: legacy.db}); err != nil {
		t.Fatalf("migrate past the conversion: %v", err)
	}
	store := NewStore(legacy.db, time.Now)
	for i, c := range cases {
		t.Run(c.Name, func(t *testing.T) {
			skipped := func(scope, key string) bool { return slices.Contains(c.Skipped, scope+"/"+key) }
			_, envHasModel := c.Environment["protection.decision_model"]
			_, envHasAllowlist := c.Environment["protection.allowlist"]
			configs := map[string]agentConfig{}
			for _, scope := range []struct{ name, envID string }{{"application", ""}, {"environment", ids[i][1]}} {
				config, err := store.ResolveApplicationConfig(t.Context(), ids[i][0], scope.envID)
				if err != nil {
					t.Fatalf("%s: %v", scope.name, err)
				}
				encoded, err := json.Marshal(config)
				if err != nil {
					t.Fatal(err)
				}
				after := readConfig(t, encoded)
				configs[scope.name] = after
				reading := c.Agents[scope.name]

				// Whether the scope reads a value the conversion left out:
				// its own row's, or at an environment without its own row,
				// the application's.
				atEnvironment := scope.name == "environment"
				allowlistLeftOut := skipped(scope.name, "protection.allowlist") ||
					(atEnvironment && !envHasAllowlist && skipped("application", "protection.allowlist"))
				modelLeftOut := skipped(scope.name, "protection.decision_model") ||
					(atEnvironment && !envHasModel && skipped("application", "protection.decision_model"))

				want := reading.Java
				if allowlistLeftOut {
					// The scope has what it inherits: the application's
					// converted allowlist, or the defaults.
					inherited := agentConfig{entries: []string{}}
					if atEnvironment && skipped("environment", "protection.allowlist") {
						inherited = configs["application"]
					}
					if after.allowlistEnabled != inherited.allowlistEnabled || !slices.Equal(after.entries, inherited.entries) {
						t.Errorf("%s: the allowlist left out was replaced by enabled=%v with %d entries, expected what the scope inherits: enabled=%v with %d entries",
							scope.name, after.allowlistEnabled, len(after.entries), inherited.allowlistEnabled, len(inherited.entries))
					}
					fromInherited := inherited.javaReading(reading.Java.Allowlisted)
					want.AllowlistEnabled, want.AllowlistEntries, want.Allowlisted = fromInherited.AllowlistEnabled, fromInherited.AllowlistEntries, fromInherited.Allowlisted
				}
				if reading.Java.Rejected != "" && !allowlistLeftOut {
					expected, ok := afterJavaRefused[c.Name]
					if !ok {
						t.Fatalf("%s: the Java agent refused the old config (%s) and no expectation says what it holds now", scope.name, reading.Java.Rejected)
					}
					if !slices.Equal(after.entries, expected) {
						t.Errorf("%s: allowlist entries after the upgrade are %q, expected %q", scope.name, after.entries, expected)
					}
				} else if got := after.javaReading(want.Allowlisted); !reflect.DeepEqual(got, want) {
					t.Errorf("%s: the Java agent reads the upgraded config differently in %s", scope.name, strings.Join(javaDifferences(want, got), ", "))
				}
				// Only a cloud "log" changes what the daemon applies
				// (AgentControl: cloud == Log, else the host's own), so a
				// "block" the conversion writes where the old API sent a word
				// nobody accepts is the same to it.
				if want, got := isLog(reading.Daemon.OutsideRequest), isLog(after.daemonOutsideRequest()); want != got {
					t.Errorf("%s: the daemon reads outside_request %v after the upgrade, it read %v before", scope.name, deref(after.daemonOutsideRequest()), deref(reading.Daemon.OutsideRequest))
				}

				if modelLeftOut {
					// The application's converted model, or none.
					var inherited map[string]any
					if atEnvironment && skipped("environment", "protection.decision_model") {
						inherited = configs["application"].decisionModel
					}
					if differing := modelDifferences(inherited, after.decisionModel); len(differing) > 0 {
						t.Errorf("%s: the model left out was replaced by one other than the scope inherits, in %s", scope.name, strings.Join(differing, "; "))
					}
					continue
				}
				model := reading.Daemon.DecisionModel
				if model.DecodeError != "" {
					t.Errorf("%s: the daemon could not decode the old model (%s) and the conversion kept it", scope.name, model.DecodeError)
				}
				if !model.Present {
					if after.decisionModel != nil {
						t.Errorf("%s: the old config had no decision model, the upgraded one has %d members", scope.name, len(after.decisionModel))
					}
					continue
				}
				if differing := modelDifferences(model.Patch, after.decisionModel); len(differing) > 0 {
					t.Errorf("%s: the daemon decodes the upgraded decision model differently in %s", scope.name, strings.Join(differing, "; "))
				}
			}
		})
	}
}

// A failing upgrade test names the members that differ and never prints a
// credential: endpoints lose their userinfo, query and fragment, and the Java
// reading is compared part by part, without the entries.
func TestUpgradeDiagnosticsHoldNoCredentials(t *testing.T) {
	differing := strings.Join(modelDifferences(
		map[string]any{"endpoint": "https://user:S3CR3T@llm.example.com/v1?token=S3CR3T#S3CR3T", "timeout_ms": 1500.0},
		map[string]any{"endpoint": "https://llm.example.com/v1", "timeout_ms": 1500.0},
	), "; ")
	if strings.Contains(differing, "S3CR3T") || !strings.HasPrefix(differing, "endpoint: ") || strings.Contains(differing, "timeout_ms") {
		t.Errorf("model differences %q: expected the endpoint alone, redacted", differing)
	}
	parts := javaDifferences(javaReading{AllowlistEntries: []string{"S3CR3T"}}, javaReading{Enforces: true})
	if !slices.Equal(parts, []string{"allowlist_entries", "enforces"}) {
		t.Errorf("Java reading differences %q, expected the names of the two parts", parts)
	}
}

// setDifference is what a holds and b does not.
func setDifference(a, b []string) []string {
	var out []string
	for _, item := range a {
		if !slices.Contains(b, item) {
			out = append(out, item)
		}
	}
	return out
}

func isLog(s *string) bool { return s != nil && *s == "log" }

func deref(s *string) string {
	if s == nil {
		return "nothing"
	}
	return *s
}

// javaDifferences names the parts of what the Java agent holds that differ,
// without the values: entries and probes can be anything a row held.
func javaDifferences(want, got javaReading) []string {
	var out []string
	w, g := reflect.ValueOf(want), reflect.ValueOf(got)
	for i := range w.NumField() {
		if !reflect.DeepEqual(w.Field(i).Interface(), g.Field(i).Interface()) {
			out = append(out, w.Type().Field(i).Tag.Get("json"))
		}
	}
	return out
}

// modelDifferences names the decision model members that differ, with the
// values a reader needs, endpoints without userinfo, query or fragment.
func modelDifferences(want, got map[string]any) []string {
	if (want == nil) != (got == nil) {
		return []string{fmt.Sprintf("presence: expected a model %v, got one %v", want != nil, got != nil)}
	}
	var out []string
	for _, name := range decisionModelMembers {
		if !reflect.DeepEqual(want[name], got[name]) {
			show := func(v any) string {
				if s, ok := v.(string); ok && name == "endpoint" {
					return redactEndpoint(s)
				}
				return fmt.Sprint(v)
			}
			out = append(out, fmt.Sprintf("%s: expected %s, got %s", name, show(want[name]), show(got[name])))
		}
	}
	return out
}

// redactEndpoint is the endpoint as stored, unless it holds userinfo, a query
// or a fragment, which are replaced.
func redactEndpoint(endpoint string) string {
	parsed, err := url.Parse(strings.TrimSpace(endpoint))
	if err != nil {
		if strings.ContainsAny(endpoint, "@?#") {
			return "<an endpoint that does not parse, with @, ? or #>"
		}
		return endpoint
	}
	if parsed.User == nil && parsed.RawQuery == "" && !parsed.ForceQuery && parsed.Fragment == "" {
		return endpoint
	}
	parsed.User, parsed.RawQuery, parsed.Fragment = nil, "", ""
	return parsed.String() + " (userinfo, query and fragment redacted)"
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
			t.Fatalf("an allowlist entry is a %T, not a string", item)
		}
		read.entries = append(read.entries, entry)
	}
	for name, member := range config.DecisionModel {
		if !slices.Contains(decisionModelMembers, name) || member == nil {
			t.Fatalf("decision model member %q is not one the daemon takes from a cloud policy", name)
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
