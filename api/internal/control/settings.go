package control

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Protection settings are set per application and per environment. An
// environment takes each field it does not set from its application, and an
// application each field it does not set from the defaults. Hardening and the
// allowlist layer field by field; the decision model is one field, replaced
// whole, and no scope setting it leaves each host daemon on its own
// configuration.

type SettingSource string

const (
	SourceDefault     SettingSource = "default"
	SourceApplication SettingSource = "application"
	SourceEnvironment SettingSource = "environment"
)

const (
	HardeningMonitor    = "monitor"
	HardeningEnforce    = "enforce"
	OutsideRequestBlock = "block"
	OutsideRequestLog   = "log"
	MaxAllowlistEntries = 128
	MaxAllowlistBytes   = 256
)

type Hardening struct {
	Mode                  string `json:"mode"`
	BlockReflectionAbuse  bool   `json:"block_reflection_abuse"`
	BlockProcessExecution bool   `json:"block_process_execution"`
	OutsideRequest        string `json:"outside_request"`
}

type Allowlist struct {
	Enabled bool     `json:"enabled"`
	Entries []string `json:"entries"`
}

// DecisionModel is the semantic decision model a cloud scope hands every host
// daemon. Upstream API keys stay on each daemon and have no member here.
type DecisionModel struct {
	Enabled           bool     `json:"enabled"`
	Provider          string   `json:"provider"`
	Endpoint          string   `json:"endpoint"`
	Model             string   `json:"model"`
	BlockThreshold    float64  `json:"block_threshold"`
	LogThreshold      float64  `json:"log_threshold"`
	TimeoutMs         int      `json:"timeout_ms"`
	FailMode          string   `json:"fail_mode"`
	TriggerMode       string   `json:"trigger_mode"`
	RequireSuspicious bool     `json:"require_suspicious"`
	EnabledHooks      []string `json:"enabled_hooks"`
	URIAllowlist      []string `json:"uri_allowlist"`
	URIExcludelist    []string `json:"uri_excludelist"`
}

// SettingsFields are the fields one scope sets. A nil field is not set there.
type SettingsFields struct {
	Hardening     HardeningFields
	Allowlist     AllowlistFields
	DecisionModel *DecisionModel
}

type HardeningFields struct {
	Mode                  *string
	BlockReflectionAbuse  *bool
	BlockProcessExecution *bool
	OutsideRequest        *string
}

type AllowlistFields struct {
	Enabled *bool
	Entries *[]string
}

// StoredSettings is what one scope stores. Revision counts its writes; a scope
// that stores nothing has revision 0, and stored rows are never removed while
// their scope exists, so a revision never repeats.
type StoredSettings struct {
	Fields    SettingsFields
	Revision  int64
	UpdatedBy *SettingsEditor
	UpdatedAt time.Time
}

// SettingsEditor is who last wrote a scope's settings, as recorded by that
// write: the user's id and the email they had then. Renaming or deleting the
// user changes nothing here.
type SettingsEditor struct {
	ID    string
	Email string
}

// SettingsScope names an application's settings, or one of its environments'
// when EnvironmentID is set.
type SettingsScope struct {
	ApplicationID string
	EnvironmentID string
}

// ScopeSettings is a scope's settings as the console shows them: the values in
// effect, the fields set at this scope, and where each effective value comes from.
type ScopeSettings struct {
	Scope     SettingsScope
	Effective EffectiveSettings
	Own       SettingsFields
	Sources   SettingsSources
	Revision  string
	UpdatedBy *SettingsEditor
	UpdatedAt time.Time
}

// EffectiveSettings are the settings in effect at a scope. DecisionModel is
// the server defaults when no scope configures one (Sources.DecisionModel is
// then default).
type EffectiveSettings struct {
	Hardening     Hardening
	Allowlist     Allowlist
	DecisionModel DecisionModel
}

type SettingsSources struct {
	Mode                  SettingSource
	BlockReflectionAbuse  SettingSource
	BlockProcessExecution SettingSource
	OutsideRequest        SettingSource
	AllowlistEnabled      SettingSource
	AllowlistEntries      SettingSource
	DecisionModel         SettingSource
}

// ApplicationConfig is the configuration agents receive with their policy.
// DecisionModel is absent when no scope configures one, so each host daemon
// keeps its own.
type ApplicationConfig struct {
	Allowlist     Allowlist      `json:"allowlist"`
	Hardening     Hardening      `json:"hardening"`
	DecisionModel *DecisionModel `json:"decision_model,omitempty"`
}

func DefaultHardening() Hardening {
	return Hardening{Mode: HardeningMonitor, BlockReflectionAbuse: true, BlockProcessExecution: true, OutsideRequest: OutsideRequestBlock}
}

func DefaultAllowlist() Allowlist {
	return Allowlist{Entries: []string{}}
}

// DefaultDecisionModel is where a scope that configures no decision model
// starts from. It is disabled.
func DefaultDecisionModel() DecisionModel {
	return DecisionModel{
		Provider:          DefaultDecisionModelProvider,
		Endpoint:          DefaultDecisionModelEndpoint,
		Model:             DefaultDecisionModelModel,
		BlockThreshold:    DefaultBlockThreshold,
		LogThreshold:      DefaultLogThreshold,
		TimeoutMs:         DefaultDecisionTimeoutMs,
		FailMode:          "open",
		TriggerMode:       "suspicious_miss",
		RequireSuspicious: true,
		EnabledHooks:      slices.Clone(SemanticDecisionHooks),
		URIAllowlist:      []string{},
		URIExcludelist:    []string{},
	}
}

// ResolveSettings computes a scope's settings from what its application and,
// for an environment, the environment store. Pass a zero environment for an
// application's own settings.
func ResolveSettings(scope SettingsScope, application StoredSettings, environment StoredSettings) ScopeSettings {
	app, env := application.Fields, environment.Fields
	own := application
	revision := strconv.FormatInt(application.Revision, 10)
	if scope.EnvironmentID != "" {
		own = environment
		revision += "." + strconv.FormatInt(environment.Revision, 10)
	}
	defaults := DefaultHardening()
	var view ScopeSettings
	effective, sources := &view.Effective, &view.Sources
	effective.Hardening.Mode, sources.Mode = layered(defaults.Mode, app.Hardening.Mode, env.Hardening.Mode)
	effective.Hardening.BlockReflectionAbuse, sources.BlockReflectionAbuse = layered(defaults.BlockReflectionAbuse, app.Hardening.BlockReflectionAbuse, env.Hardening.BlockReflectionAbuse)
	effective.Hardening.BlockProcessExecution, sources.BlockProcessExecution = layered(defaults.BlockProcessExecution, app.Hardening.BlockProcessExecution, env.Hardening.BlockProcessExecution)
	effective.Hardening.OutsideRequest, sources.OutsideRequest = layered(defaults.OutsideRequest, app.Hardening.OutsideRequest, env.Hardening.OutsideRequest)
	effective.Allowlist.Enabled, sources.AllowlistEnabled = layered(false, app.Allowlist.Enabled, env.Allowlist.Enabled)
	effective.Allowlist.Entries, sources.AllowlistEntries = layered([]string{}, app.Allowlist.Entries, env.Allowlist.Entries)
	effective.DecisionModel, sources.DecisionModel = layered(DefaultDecisionModel(), app.DecisionModel, env.DecisionModel)
	view.Scope = scope
	view.Effective = view.Effective.clone()
	view.Own = own.Fields.clone()
	view.Revision = revision
	view.UpdatedBy = clonePointer(own.UpdatedBy)
	view.UpdatedAt = own.UpdatedAt
	return view
}

func layered[T any](fallback T, application *T, environment *T) (T, SettingSource) {
	switch {
	case environment != nil:
		return *environment, SourceEnvironment
	case application != nil:
		return *application, SourceApplication
	}
	return fallback, SourceDefault
}

// AgentConfig is the configuration agents of this scope receive.
func (v ScopeSettings) AgentConfig() ApplicationConfig {
	config := ApplicationConfig{Allowlist: v.Effective.Allowlist, Hardening: v.Effective.Hardening}
	if v.Sources.DecisionModel != SourceDefault {
		model := v.Effective.DecisionModel
		config.DecisionModel = &model
	}
	return config
}

// settingField is one field a scope can set, under its contract name
// (SettingField), which is also its JSON pointer with "/" for ".".
type settingField struct {
	name  string
	isSet func(*SettingsFields) bool
	clear func(*SettingsFields)
	take  func(dst *SettingsFields, src *SettingsFields)
}

func field[T any](name string, at func(*SettingsFields) **T) settingField {
	return settingField{
		name:  name,
		isSet: func(f *SettingsFields) bool { return *at(f) != nil },
		clear: func(f *SettingsFields) { *at(f) = nil },
		take: func(dst *SettingsFields, src *SettingsFields) {
			if value := *at(src); value != nil {
				*at(dst) = value
			}
		},
	}
}

var settingFields = []settingField{
	field("hardening.mode", func(f *SettingsFields) **string { return &f.Hardening.Mode }),
	field("hardening.block_reflection_abuse", func(f *SettingsFields) **bool { return &f.Hardening.BlockReflectionAbuse }),
	field("hardening.block_process_execution", func(f *SettingsFields) **bool { return &f.Hardening.BlockProcessExecution }),
	field("hardening.outside_request", func(f *SettingsFields) **string { return &f.Hardening.OutsideRequest }),
	field("allowlist.enabled", func(f *SettingsFields) **bool { return &f.Allowlist.Enabled }),
	field("allowlist.entries", func(f *SettingsFields) **[]string { return &f.Allowlist.Entries }),
	field("decision_model", func(f *SettingsFields) **DecisionModel { return &f.DecisionModel }),
}

// Names lists the fields set, in contract order.
func (f SettingsFields) Names() []string {
	names := []string{}
	for _, field := range settingFields {
		if field.isSet(&f) {
			names = append(names, field.name)
		}
	}
	return names
}

func (f SettingsFields) clone() SettingsFields {
	out := f
	out.Hardening = HardeningFields{
		Mode:                  clonePointer(f.Hardening.Mode),
		BlockReflectionAbuse:  clonePointer(f.Hardening.BlockReflectionAbuse),
		BlockProcessExecution: clonePointer(f.Hardening.BlockProcessExecution),
		OutsideRequest:        clonePointer(f.Hardening.OutsideRequest),
	}
	out.Allowlist.Enabled = clonePointer(f.Allowlist.Enabled)
	if f.Allowlist.Entries != nil {
		entries := slices.Clone(*f.Allowlist.Entries)
		out.Allowlist.Entries = &entries
	}
	if f.DecisionModel != nil {
		model := f.DecisionModel.clone()
		out.DecisionModel = &model
	}
	return out
}

func clonePointer[T any](value *T) *T {
	if value == nil {
		return nil
	}
	copied := *value
	return &copied
}

// Clone copies the stored settings so a caller cannot change them through
// the copy.
func (s StoredSettings) Clone() StoredSettings {
	s.Fields = s.Fields.clone()
	s.UpdatedBy = clonePointer(s.UpdatedBy)
	return s
}

func (e EffectiveSettings) clone() EffectiveSettings {
	e.Allowlist.Entries = slices.Clone(e.Allowlist.Entries)
	e.DecisionModel = e.DecisionModel.clone()
	return e
}

func (m DecisionModel) clone() DecisionModel {
	m.EnabledHooks = slices.Clone(m.EnabledHooks)
	m.URIAllowlist = slices.Clone(m.URIAllowlist)
	m.URIExcludelist = slices.Clone(m.URIExcludelist)
	return m
}

// SettingsPatch changes one scope's settings. Hardening and Allowlist set the
// members they carry, DecisionModel (the raw JSON object, validated member by
// member) replaces the scope's model, and Clear names fields (SettingField)
// that stop being set at this scope. ExpectedRevision is the revision the
// change was made against.
type SettingsPatch struct {
	ExpectedRevision string
	Hardening        *HardeningFields
	Allowlist        *AllowlistFields
	DecisionModel    json.RawMessage
	Clear            []string
}

// SettingsChange is a validated SettingsPatch.
type SettingsChange struct {
	expectedRevision string
	set              SettingsFields
	clear            []settingField
}

// PrepareSettingsPatch validates a patch on its own: the request's shape and
// every value it sets. ApplySettingsChange then checks it against the stored
// settings.
func PrepareSettingsPatch(patch SettingsPatch) (SettingsChange, error) {
	var problems fieldProblems
	change := SettingsChange{expectedRevision: patch.ExpectedRevision}
	if patch.ExpectedRevision == "" {
		problems.add("/expected_revision", FieldRequired, "is required")
	}
	if h := patch.Hardening; h != nil {
		if *h == (HardeningFields{}) {
			problems.add("/hardening", FieldInvalid, "must set at least one field")
		}
		change.set.Hardening = *h
	}
	if a := patch.Allowlist; a != nil {
		if a.Enabled == nil && a.Entries == nil {
			problems.add("/allowlist", FieldInvalid, "must set at least one field")
		}
		change.set.Allowlist = *a
	}
	problems = append(problems, validateSettingsFields(change.set)...)
	if patch.DecisionModel != nil {
		model, modelProblems := parseDecisionModelInput(patch.DecisionModel)
		problems = append(problems, modelProblems...)
		change.set.DecisionModel = &model
	}
	change.set = change.set.clone()
	named := map[string]bool{}
	for i, name := range patch.Clear {
		path := "/clear/" + strconv.Itoa(i)
		index := slices.IndexFunc(settingFields, func(f settingField) bool { return f.name == name })
		switch {
		case index < 0:
			problems.add(path, FieldInvalidFormat, "is not a setting")
		case named[name]:
			problems.add(path, FieldInvalid, "names a setting twice")
		case settingFields[index].isSet(&change.set):
			problems.add(path, FieldConflict, "names a setting this request also sets")
		default:
			change.clear = append(change.clear, settingFields[index])
		}
		named[name] = true
	}
	if patch.Hardening == nil && patch.Allowlist == nil && patch.DecisionModel == nil && len(patch.Clear) == 0 {
		problems.add("", FieldRequired, "must set or clear at least one setting")
	}
	return change, problems.err()
}

// AuditDetails records which fields a change sets and clears.
func (c SettingsChange) AuditDetails(scope SettingsScope) map[string]any {
	cleared := make([]string, 0, len(c.clear))
	for _, field := range c.clear {
		cleared = append(cleared, field.name)
	}
	return map[string]any{"environment_id": scope.EnvironmentID, "set": c.set.Names(), "clear": cleared}
}

// ApplySettingsChange checks a prepared change against the scope's stored
// settings and returns the fields the scope sets afterwards. A stale revision
// is a conflict; a change that leaves the fields as they were, or a result
// that is not valid as a whole (a stored value that today's rules refuse),
// is invalid. Call it under the lock that serializes the scope's writes.
func ApplySettingsChange(change SettingsChange, current ScopeSettings) (SettingsFields, error) {
	if change.expectedRevision != current.Revision {
		return SettingsFields{}, ErrSettingsChanged
	}
	next := current.Own.clone()
	for _, field := range settingFields {
		field.take(&next, &change.set)
	}
	for _, field := range change.clear {
		field.clear(&next)
	}
	if reflect.DeepEqual(next, current.Own) {
		return SettingsFields{}, InvalidField("", FieldInvalid, "changes nothing: every field already has the requested state")
	}
	if problems := validateSettingsFields(next); len(problems) > 0 {
		return SettingsFields{}, problems.err()
	}
	return next.clone(), nil
}

// ErrSettingsChanged answers a settings change made against a revision that
// is no longer current.
var ErrSettingsChanged = ConflictError{
	Resource: "settings",
	Field:    "/expected_revision",
	Message:  "These settings changed since they were loaded. Review the current settings and try again.",
}

// validateSettingsFields checks every field that is set against the rules a
// stored value must meet.
func validateSettingsFields(f SettingsFields) fieldProblems {
	var problems fieldProblems
	if mode := f.Hardening.Mode; mode != nil && *mode != HardeningMonitor && *mode != HardeningEnforce {
		problems.add("/hardening/mode", FieldInvalidFormat, "must be monitor or enforce")
	}
	if outside := f.Hardening.OutsideRequest; outside != nil && *outside != OutsideRequestBlock && *outside != OutsideRequestLog {
		problems.add("/hardening/outside_request", FieldInvalidFormat, "must be block or log")
	}
	if entries := f.Allowlist.Entries; entries != nil {
		problems = append(problems, validatePatterns("/allowlist/entries", *entries, MaxAllowlistEntries, MaxAllowlistBytes, true)...)
	}
	if f.DecisionModel != nil {
		problems = append(problems, validateDecisionModel(*f.DecisionModel)...)
	}
	return problems
}

// validatePatterns checks a list of URI patterns: at most maxEntries, each at
// most maxBytes long without control characters, and non-empty if nonEmpty.
func validatePatterns(path string, patterns []string, maxEntries int, maxBytes int, nonEmpty bool) fieldProblems {
	var problems fieldProblems
	if len(patterns) > maxEntries {
		problems.add(path, FieldTooLong, fmt.Sprintf("must have at most %d entries", maxEntries))
		return problems
	}
	for i, pattern := range patterns {
		at := path + "/" + strconv.Itoa(i)
		switch {
		case nonEmpty && pattern == "":
			problems.add(at, FieldTooShort, "must not be empty")
		case len(pattern) > maxBytes:
			problems.add(at, FieldTooLong, fmt.Sprintf("must be at most %d bytes", maxBytes))
		case strings.ContainsFunc(pattern, isControl):
			problems.add(at, FieldInvalidFormat, "must not contain control characters")
		}
	}
	return problems
}

func isControl(r rune) bool { return r < 0x20 || r == 0x7f }

func validateDecisionModel(m DecisionModel) fieldProblems {
	return append(validateDecisionValues(m), validateDecisionLists(m)...)
}

// validateDecisionValues checks the members that are not lists.
func validateDecisionValues(m DecisionModel) fieldProblems {
	var problems fieldProblems
	at := func(member string) string { return "/decision_model/" + member }
	if !slices.Contains(decisionModelProviders, m.Provider) {
		problems.add(at("provider"), FieldInvalidFormat, "must be one of "+strings.Join(decisionModelProviders, ", "))
	}
	switch {
	case m.Endpoint == "":
		if m.Enabled {
			problems.add(at("endpoint"), FieldRequired, "is required when the decision model is enabled")
		}
	case utf8.RuneCountInString(m.Endpoint) > MaxDecisionEndpointLength:
		problems.add(at("endpoint"), FieldTooLong, fmt.Sprintf("must be at most %d characters", MaxDecisionEndpointLength))
	default:
		if problem := endpointProblem(m.Endpoint); problem != "" {
			problems.add(at("endpoint"), FieldInvalidFormat, problem)
		}
	}
	if utf8.RuneCountInString(m.Model) > MaxDecisionModelLength {
		problems.add(at("model"), FieldTooLong, fmt.Sprintf("must be at most %d characters", MaxDecisionModelLength))
	}
	if !(m.BlockThreshold > 0 && m.BlockThreshold <= 1) {
		problems.add(at("block_threshold"), FieldOutOfRange, "must be greater than 0 and at most 1")
	}
	switch {
	case !(m.LogThreshold >= 0 && m.LogThreshold <= 1):
		problems.add(at("log_threshold"), FieldOutOfRange, "must be between 0 and 1")
	case m.LogThreshold > m.BlockThreshold:
		problems.add(at("log_threshold"), FieldOutOfRange, "must not exceed block_threshold")
	}
	if m.TimeoutMs < MinDecisionTimeoutMs || m.TimeoutMs > MaxDecisionTimeoutMs {
		problems.add(at("timeout_ms"), FieldOutOfRange, fmt.Sprintf("must be between %d and %d", MinDecisionTimeoutMs, MaxDecisionTimeoutMs))
	}
	if m.FailMode != "open" && m.FailMode != "closed" {
		problems.add(at("fail_mode"), FieldInvalidFormat, "must be open or closed")
	}
	if !slices.Contains(decisionTriggerModes, m.TriggerMode) {
		problems.add(at("trigger_mode"), FieldInvalidFormat, "must be one of "+strings.Join(decisionTriggerModes, ", "))
	}
	return problems
}

// validateDecisionLists checks the hook and URI pattern lists.
func validateDecisionLists(m DecisionModel) fieldProblems {
	at := func(member string) string { return "/decision_model/" + member }
	problems := validateHooks(m.EnabledHooks)
	problems = append(problems, validatePatterns(at("uri_allowlist"), m.URIAllowlist, MaxDecisionListEntries, MaxDecisionPatternBytes, false)...)
	problems = append(problems, validatePatterns(at("uri_excludelist"), m.URIExcludelist, MaxDecisionListEntries, MaxDecisionPatternBytes, false)...)
	return problems
}

// validateHooks checks that every enabled hook is one the decision model can
// adjudicate (DecisionModelSetting.allowed_hooks) and none repeats.
func validateHooks(hooks []string) fieldProblems {
	var problems fieldProblems
	if len(hooks) > len(SemanticDecisionHooks) {
		problems.add("/decision_model/enabled_hooks", FieldTooLong, fmt.Sprintf("must list each of the %d hooks at most once", len(SemanticDecisionHooks)))
		return problems
	}
	seen := map[string]bool{}
	for i, hook := range hooks {
		at := "/decision_model/enabled_hooks/" + strconv.Itoa(i)
		switch {
		case !slices.Contains(SemanticDecisionHooks, hook):
			problems.add(at, FieldNotAllowed, "is not a hook the decision model can adjudicate")
		case seen[hook]:
			problems.add(at, FieldInvalid, "repeats a hook")
		}
		seen[hook] = true
	}
	return problems
}

var (
	decisionModelProviders = []string{"jev", "openai_decisions", "generic_http", "openai_compatible"}
	decisionTriggerModes   = []string{"suspicious_miss", "adjudicate_findings", "both"}
)

// endpointProblem explains why a cloud decision endpoint is refused, or
// returns "". Local scorers are configured on the host daemon itself.
func endpointProblem(endpoint string) string {
	parsed, err := url.Parse(endpoint)
	switch {
	case err != nil || parsed.Scheme != "https" || parsed.Hostname() == "":
		return "must be an https:// URL"
	case parsed.User != nil:
		return "must not contain credentials"
	case parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" || strings.ContainsAny(endpoint, "?#"):
		return "must not contain a query or fragment"
	case isDisallowedCloudEndpointHost(parsed.Hostname()):
		return "must be a public host, not a loopback, private or link-local one"
	}
	return ""
}

// decisionModelMembers are the members DecisionModelInput requires.
var decisionModelMembers = []string{"enabled", "provider", "endpoint", "model", "block_threshold", "log_threshold", "timeout_ms",
	"fail_mode", "trigger_mode", "require_suspicious", "enabled_hooks", "uri_allowlist", "uri_excludelist"}

// parseDecisionModelInput reads a DecisionModelInput from its raw JSON, so a
// member that is missing is reported instead of read as its zero value. Once
// every member decodes, all value problems are reported together: lists are
// checked as sent, so pointers index the client's own entries, and the other
// members after normalizing (trimmed, provider defaults for an empty endpoint
// or model, URI patterns without blanks or repeats, hooks sorted).
func parseDecisionModelInput(raw json.RawMessage) (DecisionModel, fieldProblems) {
	var problems fieldProblems
	var members map[string]json.RawMessage
	if err := json.Unmarshal(raw, &members); err != nil || members == nil {
		problems.add("/decision_model", FieldInvalidType, "must be an object")
		return DecisionModel{}, problems
	}
	at := func(member string) string { return "/decision_model/" + member }
	if key, present := members["api_key"]; present {
		var text *string
		if json.Unmarshal(key, &text) != nil || (text != nil && strings.TrimSpace(*text) != "") {
			problems.add(at("api_key"), FieldNotAllowed, "must be configured on each host daemon (OHMYRASP_DECISION_MODEL_API_KEY), never here")
		}
	}
	for _, member := range decisionModelMembers {
		if value, present := members[member]; !present || bytes.Equal(value, []byte("null")) {
			problems.add(at(member), FieldRequired, "is required")
		}
	}
	if len(problems) > 0 {
		return DecisionModel{}, problems
	}
	var m DecisionModel
	decode := func(member string, target any, kind string) {
		if json.Unmarshal(members[member], target) != nil {
			problems.add(at(member), FieldInvalidType, "must be "+kind)
		}
	}
	decode("enabled", &m.Enabled, "true or false")
	decode("provider", &m.Provider, "a string")
	decode("endpoint", &m.Endpoint, "a string")
	decode("model", &m.Model, "a string")
	decode("block_threshold", &m.BlockThreshold, "a number")
	decode("log_threshold", &m.LogThreshold, "a number")
	decode("timeout_ms", &m.TimeoutMs, "an integer")
	decode("fail_mode", &m.FailMode, "a string")
	decode("trigger_mode", &m.TriggerMode, "a string")
	decode("require_suspicious", &m.RequireSuspicious, "true or false")
	decode("enabled_hooks", &m.EnabledHooks, "an array of strings")
	decode("uri_allowlist", &m.URIAllowlist, "an array of strings")
	decode("uri_excludelist", &m.URIExcludelist, "an array of strings")
	if len(problems) > 0 {
		return DecisionModel{}, problems
	}
	lists := validateDecisionLists(m)
	m.Endpoint = strings.TrimSpace(m.Endpoint)
	m.Model = strings.TrimSpace(m.Model)
	if m.Endpoint == "" {
		m.Endpoint = providerDefaults[m.Provider].endpoint
	}
	if m.Model == "" {
		m.Model = providerDefaults[m.Provider].model
	}
	m.EnabledHooks = slices.Clone(m.EnabledHooks)
	slices.Sort(m.EnabledHooks)
	m.URIAllowlist = normalizePatterns(m.URIAllowlist)
	m.URIExcludelist = normalizePatterns(m.URIExcludelist)
	if problems = append(validateDecisionValues(m), lists...); len(problems) > 0 {
		return DecisionModel{}, problems
	}
	return m, nil
}

var providerDefaults = map[string]struct{ endpoint, model string }{
	"jev":              {DefaultDecisionModelEndpoint, DefaultDecisionModelModel},
	"openai_decisions": {DefaultOpenAIDecisionsModelEndpoint, DefaultOpenAIDecisionsModelName},
}

func normalizePatterns(patterns []string) []string {
	out := []string{}
	for _, pattern := range patterns {
		if pattern = strings.TrimSpace(pattern); pattern != "" && !slices.Contains(out, pattern) {
			out = append(out, pattern)
		}
	}
	return out
}

// StoredDecisionModel reads a decision model as stored. Stored JSON predates
// today's rules, so it is read leniently: a member that is missing or of the
// wrong type takes the server default, and an endpoint loses credentials,
// query and fragment (or is dropped when it is not an https URL).
func StoredDecisionModel(raw []byte) DecisionModel {
	m := DefaultDecisionModel()
	var members map[string]json.RawMessage
	if json.Unmarshal(raw, &members) != nil {
		return m
	}
	read := func(member string, target any) {
		if value, present := members[member]; present {
			// A value of the wrong type leaves the default in place.
			_ = json.Unmarshal(value, target)
		}
	}
	read("enabled", &m.Enabled)
	read("provider", &m.Provider)
	read("endpoint", &m.Endpoint)
	read("model", &m.Model)
	read("block_threshold", &m.BlockThreshold)
	read("log_threshold", &m.LogThreshold)
	read("timeout_ms", &m.TimeoutMs)
	read("fail_mode", &m.FailMode)
	read("trigger_mode", &m.TriggerMode)
	read("require_suspicious", &m.RequireSuspicious)
	read("enabled_hooks", &m.EnabledHooks)
	read("uri_allowlist", &m.URIAllowlist)
	read("uri_excludelist", &m.URIExcludelist)
	m.Endpoint = storedEndpoint(m.Endpoint)
	for _, list := range []*[]string{&m.EnabledHooks, &m.URIAllowlist, &m.URIExcludelist} {
		if *list == nil {
			*list = []string{}
		}
	}
	return m
}

func storedEndpoint(endpoint string) string {
	parsed, err := url.Parse(strings.TrimSpace(endpoint))
	if err != nil || strings.ToLower(parsed.Scheme) != "https" || parsed.Hostname() == "" {
		return ""
	}
	parsed.User = nil
	parsed.RawQuery = ""
	parsed.ForceQuery = false
	parsed.Fragment = ""
	parsed.RawFragment = ""
	return parsed.String()
}

type fieldProblems []FieldError

func (p *fieldProblems) add(path string, code string, message string) {
	*p = append(*p, FieldError{Path: path, Code: code, Message: message})
}

func (p fieldProblems) err() error {
	if len(p) == 0 {
		return nil
	}
	return ValidationError{Fields: p}
}
