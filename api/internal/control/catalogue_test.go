package control

import (
	"encoding/json"
	"testing"
	"time"
)

func TestValidateRulesAcceptsGeneratedCatalogueAlgorithms(t *testing.T) {
	cases := []struct {
		hook      string
		algorithm string
	}{
		{hook: "archive", algorithm: "archive_traversal"},
		{hook: "archive", algorithm: "java8_archive_entry_traversal_write"},
		{hook: "deserialization", algorithm: "deserialization_gadget"},
		{hook: "jdbc", algorithm: "jdbc_h2_init"},
		{hook: "jdbc", algorithm: "java8_jdbc_h2_code_execution"},
		{hook: "request", algorithm: "request_path_confusion"},
		{hook: "request", algorithm: "java17_request_path_confusion"},
		{hook: "request", algorithm: "request_default_jwt_secret"},
		{hook: "request", algorithm: "java11_request_default_jwt_secret"},
		{hook: "writefile", algorithm: "writefile_ntfs"},
		{hook: "writefile", algorithm: "java8_file_script_write"},
		{hook: "command", algorithm: "command_match"},
	}

	rules := make([]Rule, 0, len(cases))
	for _, tc := range cases {
		rules = append(rules, Rule{
			Name:       "Rule " + tc.algorithm,
			Hook:       tc.hook,
			Algorithm:  tc.algorithm,
			Action:     "block",
			Severity:   "high",
			Expression: `algorithm == "` + tc.algorithm + `"`,
		})
	}

	validation := ValidateRules(rules)
	if !validation.Valid {
		t.Fatalf("expected all generated-catalogue rules to validate, got errors: %#v", validation.Problems)
	}

	// Cross-hook assignment must still be rejected.
	bad := ValidateRules([]Rule{
		{Name: "Wrong hook", Hook: "sql", Algorithm: "archive_traversal", Action: "block", Expression: `algorithm == "archive_traversal"`},
		{Name: "Unknown rule", Hook: "archive", Algorithm: "archive_nonexistent", Action: "block", Expression: `algorithm == "archive_nonexistent"`},
	})
	if bad.Valid || len(bad.Problems) != 2 {
		t.Fatalf("expected 2 validation errors for mismatched/unknown algorithms, got %#v", bad)
	}
}

func TestLegacyJava8PolicyAndAlertRulesMatchCanonicalIDsOnRead(t *testing.T) {
	// Simulate an existing policy rule stored in Postgres JSONB with legacy java8_* IDs.
	const storedPolicyJSON = `{
		"id": "rul_legacy_java8",
		"name": "Legacy Java8 script write",
		"hook": "writefile",
		"algorithm": "java8_file_script_write",
		"action": "block",
		"severity": "high",
		"expression": "algorithm == \"java8_file_script_write\""
	}`
	var legacyRule Rule
	if err := json.Unmarshal([]byte(storedPolicyJSON), &legacyRule); err != nil {
		t.Fatalf("unmarshal legacy policy JSONB: %v", err)
	}
	if validation := ValidateRules([]Rule{legacyRule}); !validation.Valid {
		t.Fatalf("stored legacy java8_* policy must stay valid: %#v", validation.Problems)
	}

	canonicalEvent := SecurityEvent{
		Type:      "attack",
		Hook:      "writefile",
		Algorithm: "writeFile_script",
		Severity:  "high",
		Message:   "script write blocked",
	}
	res := TestRule(legacyRule, canonicalEvent)
	if !res.Matched || res.Confidence != 95 {
		t.Fatalf("expected legacy java8_* policy to match canonical writeFile_script with confidence 95, got %#v", res)
	}
	if canonicalEvent.Algorithm != "writeFile_script" {
		t.Fatalf("observed event algorithm must remain verbatim, got %q", canonicalEvent.Algorithm)
	}

	// Symmetric direction: canonical policy rule matching a legacy java8_* event.
	legacyEvent := SecurityEvent{
		Type:      "attack",
		Hook:      "writefile",
		Algorithm: "java8_file_script_write",
		Severity:  "high",
		Message:   "legacy backport write blocked",
	}
	canonicalRule := Rule{
		Name:       "Canonical writeFile_script",
		Hook:       "writefile",
		Algorithm:  "writeFile_script",
		Action:     "block",
		Expression: `event.algorithm == "writeFile_script"`,
	}
	if res := TestRule(canonicalRule, legacyEvent); !res.Matched || res.Confidence != 95 {
		t.Fatalf("expected canonical policy to match legacy java8_* event, got %#v", res)
	}
	if legacyEvent.Algorithm != "java8_file_script_write" {
		t.Fatalf("observed legacy event algorithm must remain verbatim, got %q", legacyEvent.Algorithm)
	}

	// Negation (!=): aliasing must prevent false matches on negated alias expressions.
	negatedRule := Rule{
		Name:       "Exclude script write",
		Hook:       "writefile",
		Action:     "block",
		Expression: `algorithm != "java8_file_script_write"`,
	}
	if res := TestRule(negatedRule, canonicalEvent); res.Matched {
		t.Fatalf("negated legacy alias must NOT match canonical equivalent writeFile_script: %#v", res)
	}
	otherWriteEvent := SecurityEvent{Type: "attack", Hook: "writefile", Algorithm: "writeFile_NTFS"}
	if res := TestRule(negatedRule, otherWriteEvent); !res.Matched {
		t.Fatalf("negated legacy alias should match non-equivalent writeFile_NTFS: %#v", res)
	}

	// Pattern matching (contains and matches) on algorithm / event.algorithm.
	containsCanonical := Rule{
		Name:       "Contains canonical",
		Hook:       "writefile",
		Action:     "block",
		Expression: `algorithm contains "writeFile_script"`,
	}
	if res := TestRule(containsCanonical, legacyEvent); !res.Matched {
		t.Fatalf("contains canonical should match legacy alias event: %#v", res)
	}
	containsLegacy := Rule{
		Name:       "Contains legacy",
		Hook:       "writefile",
		Action:     "block",
		Expression: `event.algorithm contains "java8_file_script_write"`,
	}
	if res := TestRule(containsLegacy, canonicalEvent); !res.Matched {
		t.Fatalf("contains legacy alias should match canonical event: %#v", res)
	}
	regexCanonical := Rule{
		Name:       "Regex canonical",
		Hook:       "writefile",
		Action:     "block",
		Expression: `algorithm matches "^writeFile_.*"`,
	}
	if res := TestRule(regexCanonical, legacyEvent); !res.Matched {
		t.Fatalf("regex on canonical prefix should match legacy alias event: %#v", res)
	}
	regexJava8Prefix := Rule{
		Name:       "Regex raw java8 prefix",
		Hook:       "writefile",
		Action:     "block",
		Expression: `algorithm matches "^java8_.*"`,
	}
	if res := TestRule(regexJava8Prefix, legacyEvent); !res.Matched {
		t.Fatalf("regex on raw java8_ prefix should still match observed java8_* event: %#v", res)
	}
	if res := TestRule(regexJava8Prefix, canonicalEvent); res.Matched {
		t.Fatalf("regex on raw java8_ prefix must NOT match canonical primary event: %#v", res)
	}

	// Alert rules: equality, negation, contains, and regex matching across aliases.
	legacyAlert := AlertRule{
		Enabled:   true,
		EventType: "attack",
		Condition: `algorithm == "java8_command_execution_shell_meta"`,
	}
	cmdCanonicalEvent := SecurityEvent{Type: "attack", Hook: "command", Algorithm: "command_userinput"}
	if !MatchAlertRule(legacyAlert, cmdCanonicalEvent) {
		t.Fatal("legacy java8_* alert rule should match canonical command_userinput event")
	}
	canonicalAlert := AlertRule{
		Enabled:   true,
		EventType: "attack",
		Condition: `event.algorithm == "command_userinput"`,
	}
	cmdLegacyEvent := SecurityEvent{Type: "attack", Hook: "command", Algorithm: "java17_command_execution_shell_meta"}
	if !MatchAlertRule(canonicalAlert, cmdLegacyEvent) {
		t.Fatal("canonical alert rule should match legacy java17_* event")
	}
	negatedAlert := AlertRule{
		Enabled:   true,
		EventType: "attack",
		Condition: `algorithm != "command_userinput"`,
	}
	if MatchAlertRule(negatedAlert, cmdLegacyEvent) {
		t.Fatal("negated canonical alert rule must NOT match its java17_* alias")
	}
	patternAlert := AlertRule{
		Enabled:   true,
		EventType: "attack",
		Condition: `algorithm matches "^command_user"`,
	}
	if !MatchAlertRule(patternAlert, cmdLegacyEvent) {
		t.Fatal("regex canonical alert rule should match java17_* alias")
	}
}

func TestDerbyJdbcAndDerbySqlNeverAliasEachOther(t *testing.T) {
	if got := CanonicalAlgorithm("jdbc_derby_code_loading"); got != "jdbc_derby_code_loading" {
		t.Fatalf("expected jdbc_derby_code_loading, got %q", got)
	}
	if got := CanonicalAlgorithm("java8_jdbc_derby_code_loading"); got != "jdbc_derby_code_loading" {
		t.Fatalf("expected java8_jdbc_derby_code_loading -> jdbc_derby_code_loading, got %q", got)
	}
	if got := CanonicalAlgorithm("sql_derby_code_execution"); got != "sql_derby_code_execution" {
		t.Fatalf("expected sql_derby_code_execution, got %q", got)
	}
	if CanonicalAlgorithm("jdbc_derby_code_loading") == CanonicalAlgorithm("sql_derby_code_execution") {
		t.Fatal("Derby JDBC code loading and Derby SQL execution must never share a canonical ID")
	}
	if AlgorithmHook("jdbc_derby_code_loading") != "jdbc" {
		t.Fatalf("expected hook jdbc, got %q", AlgorithmHook("jdbc_derby_code_loading"))
	}
	if AlgorithmHook("sql_derby_code_execution") != "sql" {
		t.Fatalf("expected hook sql, got %q", AlgorithmHook("sql_derby_code_execution"))
	}
	if CanonicalAlgorithm("jdbc_h2_code_execution") == CanonicalAlgorithm("sql_h2_code_execution") {
		t.Fatal("H2 JDBC code execution and H2 SQL execution must never share a canonical ID")
	}

	// Cross-hook validation must reject Derby JDBC on sql hook and Derby SQL on jdbc hook.
	if v := ValidateRules([]Rule{{Name: "Cross", Hook: "sql", Algorithm: "jdbc_derby_code_loading", Action: "block", Expression: "true"}}); v.Valid {
		t.Fatal("jdbc_derby_code_loading must not validate under sql hook")
	}
	if v := ValidateRules([]Rule{{Name: "Cross", Hook: "jdbc", Algorithm: "sql_derby_code_execution", Action: "block", Expression: "true"}}); v.Valid {
		t.Fatal("sql_derby_code_execution must not validate under jdbc hook")
	}

	// Alert rule and policy rule matching must keep Derby JDBC and Derby SQL distinct.
	derbySqlAlert := AlertRule{Enabled: true, EventType: "attack", Condition: `algorithm == "sql_derby_code_execution"`}
	derbyJdbcEvent := SecurityEvent{Type: "attack", Hook: "jdbc", Algorithm: "java8_jdbc_derby_code_loading"}
	if MatchAlertRule(derbySqlAlert, derbyJdbcEvent) {
		t.Fatal("Derby SQL alert rule must NOT match Derby JDBC event")
	}
	derbySqlRule := Rule{Name: "Derby SQL", Hook: "sql", Algorithm: "sql_derby_code_execution", Action: "block", Expression: `algorithm == "sql_derby_code_execution"`}
	if res := TestRule(derbySqlRule, derbyJdbcEvent); res.Matched {
		t.Fatalf("Derby SQL policy rule must NOT match Derby JDBC event: %#v", res)
	}
}

func TestDefaultPolicyRulesScopedStrictlyToDefaultPolicyEntries(t *testing.T) {
	rules := DefaultPolicyRules()
	if len(rules) == 0 {
		t.Fatal("expected non-empty DefaultPolicyRules")
	}

	byAlg := make(map[string]Rule, len(rules))
	for _, r := range rules {
		byAlg[r.Algorithm] = r
	}

	// Default policy rules must include core default_policy: true rules.
	for _, required := range []string{"sql_userinput", "command_userinput", "jndi_disable_all", "writeFile_script", "xxe_protocol"} {
		if _, ok := byAlg[required]; !ok {
			t.Fatalf("expected default_policy: true rule %q in DefaultPolicyRules", required)
		}
	}

	// Non-default rules must NOT be silently added to Restore Defaults.
	for _, forbidden := range []string{
		"archive_traversal",
		"deserialization_gadget",
		"jdbc_h2_init",
		"jdbc_derby_code_loading",
		"sql_derby_code_execution",
		"request_path_confusion",
		"request_default_jwt_secret",
	} {
		if _, ok := byAlg[forbidden]; ok {
			t.Fatalf("non-default rule %q must NOT be in DefaultPolicyRules", forbidden)
		}
	}

	// Exact parity with DefaultPolicyAlgorithms map.
	expectedCount := 0
	for hook, algs := range DefaultPolicyAlgorithms {
		for _, alg := range algs {
			expectedCount++
			r, ok := byAlg[alg]
			if !ok {
				t.Fatalf("DefaultPolicyAlgorithms[%s] contains %q missing from DefaultPolicyRules", hook, alg)
			}
			if r.Hook != hook {
				t.Fatalf("DefaultPolicyRules[%q] hook=%q want %q", alg, r.Hook, hook)
			}
		}
	}
	if len(rules) != expectedCount {
		t.Fatalf("expected %d DefaultPolicyRules matching DefaultPolicyAlgorithms, got %d", expectedCount, len(rules))
	}
}

func TestCanonicalAlgorithmHandlesAsciiWhitespaceAndUnknownIDs(t *testing.T) {
	if got := CanonicalAlgorithm(""); got != "" {
		t.Fatalf("blank should return empty, got %q", got)
	}
	if got := CanonicalAlgorithm("  \t\n  "); got != "" {
		t.Fatalf("whitespace-only should return empty, got %q", got)
	}
	if got := CanonicalAlgorithm("  DELETEFILE_USERINPUT \r\n"); got != "deleteFile_userinput" {
		t.Fatalf("expected canonical deleteFile_userinput, got %q", got)
	}
	if got := CanonicalAlgorithm("  Custom_Rule  "); got != "custom_rule" {
		t.Fatalf("unknown ID should return ascii-lower trimmed form, got %q", got)
	}
	if got := AlgorithmHook("custom_rule"); got != "" {
		t.Fatalf("unknown ID should have empty hook, got %q", got)
	}
	// Kelvin sign U+212A must NOT ASCII-fold to 'k' (matching Java RuleIds.asciiLowerTrim).
	if got := CanonicalAlgorithm("\u212Aey"); got != "\u212Aey" {
		t.Fatalf("expected non-ASCII Kelvin sign preserved, got %q", got)
	}
}

func TestRetiredSelectorsExcludedAndNewlyWiredRulesAuthorable(t *testing.T) {
	// Genuinely retired legacy selectors that do not exist in rules/*.json must stay excluded.
	retired := []struct {
		hook      string
		algorithm string
	}{
		{"process", "process_match"},
		{"request", "request_unusual"},
	}
	for _, tc := range retired {
		if isSupportedPolicyAlgorithm(tc.hook, tc.algorithm) {
			t.Fatalf("retired legacy selector (%s, %s) should not be authorable", tc.hook, tc.algorithm)
		}
	}

	// All 18 primary rules wired to real JVM hooks are authorable in policies,
	// while keeping DefaultPolicyAlgorithms strictly scoped to the curated 37 defaults.
	newlyWired := []struct {
		hook      string
		algorithm string
	}{
		{"eval", "eval_regex"},
		{"expression", "expression_runtime"},
		{"include", "include_protocol"},
		{"include", "include_userinput"},
		{"link", "link_webshell"},
		{"loadlibrary", "loadLibrary_unc"},
		{"ognl", "ognl_runtime"},
		{"rename", "rename_webshell"},
		{"response", "response_dataLeak"},
		{"response", "xss_echo"},
		{"sql", "sql_regex"},
		{"sql_exception", "sql_exception"},
		{"webdav", "fileUpload_webdav"},
		{"webshell", "webshell_callable"},
		{"webshell", "webshell_command"},
		{"webshell", "webshell_eval"},
		{"webshell", "webshell_file_put_contents"},
		{"webshell", "webshell_ld_preload"},
	}
	for _, tc := range newlyWired {
		if !isSupportedPolicyAlgorithm(tc.hook, tc.algorithm) {
			t.Fatalf("wired primary rule (%s, %s) should be authorable", tc.hook, tc.algorithm)
		}
	}

	defaultCount := 0
	for _, algs := range DefaultPolicyAlgorithms {
		defaultCount += len(algs)
	}
	if defaultCount != 37 {
		t.Fatalf("expected 37 curated DefaultPolicyAlgorithms, got %d", defaultCount)
	}
}

// An alert rule reads the severity ingest stored, as the lists do: a reported
// fatal is critical, and an unknown, padded or mixed-case one is read once,
// the same way.
func TestAlertRulesReadSeverityLikeTheLists(t *testing.T) {
	rule := func(condition string) AlertRule {
		return AlertRule{Enabled: true, EventType: "attack", Condition: condition}
	}
	for _, tc := range []struct {
		reported, condition string
		want                bool
	}{
		{"fatal", `severity == "critical"`, true},
		{"FATAL", `event.severity == "critical"`, true},
		{"critical", `severity == "critical"`, true},
		{"fatal", `severity != "critical"`, false},
		{"warning", `severity == "medium"`, true},
		{"warning", `severity == "warning"`, false},
		{"weird", `severity == "unknown"`, true},
		{"", `severity == "unknown"`, true},
		{"fatal", `severity == "high"`, false},
		{"\tFATAL\t", `severity == "critical"`, true},
		{"\u00a0high\u2003", `severity == "high"`, true},
	} {
		event, err := IngestedEvent(SecurityEvent{Type: "attack", Severity: tc.reported}, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		got := MatchAlertRule(rule(tc.condition), event)
		if got != tc.want {
			t.Errorf("severity %q against %s: expected %v, got %v", tc.reported, tc.condition, tc.want, got)
		}
	}
}
