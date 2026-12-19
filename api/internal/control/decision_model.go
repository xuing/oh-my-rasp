package control

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	SettingKeyDecisionModel      = "protection.decision_model"
	DefaultDecisionModelProvider = "jev"
	DefaultDecisionModelEndpoint = "https://api.typesafe.ai/v1/systemone"
	DefaultDecisionModelModel    = "jev-latest"
	DefaultBlockThreshold        = 0.85
	DefaultLogThreshold          = 0.50
	DefaultDecisionTimeoutMs     = 1500
	MinDecisionTimeoutMs         = 100
	MaxDecisionTimeoutMs         = 15000
	MaxDecisionListEntries       = 128
	MaxDecisionPatternBytes      = 256
	MaxDecisionEndpointLength    = 2048
	MaxDecisionModelLength       = 200
)

// SemanticDecisionHooks lists every hook entry point suited for optional semantic
// decision-model probing. Pure binary-bounds checks (such as base64) are excluded.
var SemanticDecisionHooks = []string{
	"command",
	"deserialization",
	"expression",
	"fileupload",
	"jndi",
	"readfile",
	"request",
	"sql",
	"ssrf",
	"writefile",
	"xxe",
}

func MovedApplicationSettingKeys() []string {
	return []string{
		"alerts.delivery",
		"dependency.vulnerability_policy",
		"protection.allowlist",
		SettingKeyDecisionModel,
		"protection.hardening",
	}
}

// ValidateSystemSettingKey rejects empty keys and application-scoped keys on the
// global /system-settings route so reserved settings like protection.decision_model
// cannot bypass application-setting validation or leak through system settings.
func ValidateSystemSettingKey(key string) error {
	normalized := normalizeSettingKey(key)
	if normalized == "" {
		return fmt.Errorf("%w: setting key is required", ErrInvalid)
	}
	if IsApplicationScopedSetting(normalized) {
		return fmt.Errorf("%w: setting key %q is application-scoped and cannot be stored in system settings", ErrInvalid, normalized)
	}
	return nil
}

// FilterSystemSettings omits any legacy application-scoped rows from global system
// settings reads so reserved rows (such as legacy protection.decision_model entries)
// are never disclosed via GET /api/v1/system-settings.
func FilterSystemSettings(settings []SystemSetting) []SystemSetting {
	out := make([]SystemSetting, 0, len(settings))
	for _, setting := range settings {
		if IsApplicationScopedSetting(setting.Key) {
			continue
		}
		out = append(out, setting)
	}
	return out
}

func isPublicIPv4(ip net.IP) bool {
	v4 := ip.To4()
	if v4 == nil {
		return false
	}
	if v4.IsPrivate() || v4.IsLoopback() || v4.IsLinkLocalUnicast() || v4.IsLinkLocalMulticast() || v4.IsUnspecified() || v4.IsMulticast() {
		return false
	}
	// 0.0.0.0/8 ("this network")
	if v4[0] == 0 {
		return false
	}
	// 100.64.0.0/10 (Shared Address Space / CGNAT)
	if v4[0] == 100 && (v4[1]&0xc0) == 64 {
		return false
	}
	// 192.0.0.0/24 (IETF protocol assignments)
	if v4[0] == 192 && v4[1] == 0 && v4[2] == 0 {
		return false
	}
	// 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 (TEST-NET documentation)
	if (v4[0] == 192 && v4[1] == 0 && v4[2] == 2) ||
		(v4[0] == 198 && v4[1] == 51 && v4[2] == 100) ||
		(v4[0] == 203 && v4[1] == 0 && v4[2] == 113) {
		return false
	}
	// 198.18.0.0/15 (benchmarking)
	if v4[0] == 198 && (v4[1] == 18 || v4[1] == 19) {
		return false
	}
	// 240.0.0.0/4 (reserved & broadcast 255.255.255.255)
	if v4[0] >= 240 {
		return false
	}
	return true
}

func isPublicIPv6(ip net.IP) bool {
	v6 := ip.To16()
	if v6 == nil {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		return isPublicIPv4(v4)
	}
	if v6.IsLoopback() || v6.IsUnspecified() || v6.IsMulticast() || v6.IsPrivate() || v6.IsLinkLocalUnicast() || v6.IsLinkLocalMulticast() {
		return false
	}
	s0 := uint16(v6[0])<<8 | uint16(v6[1])
	s1 := uint16(v6[2])<<8 | uint16(v6[3])
	s2 := uint16(v6[4])<<8 | uint16(v6[5])
	// Only globally routable unicast (2000::/3), excluding documentation (2001:db8::/32),
	// Teredo (2001::/32), benchmarking (2001:2::/48), and ORCHID (2001:10::/28, 2001:20::/28).
	if (s0 & 0xe000) != 0x2000 {
		return false
	}
	if s0 == 0x2001 && (s1 == 0x0db8 || s1 == 0x0000 || (s1 == 0x0002 && s2 == 0x0000) || (s1&0xfff0) == 0x0010 || (s1&0xfff0) == 0x0020) {
		return false
	}
	return true
}

func isDisallowedCloudEndpointHost(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "" || h == "localhost" ||
		strings.HasSuffix(h, ".localhost") ||
		strings.HasSuffix(h, ".local") ||
		strings.HasSuffix(h, ".internal") ||
		strings.HasSuffix(h, ".localdomain") ||
		strings.HasSuffix(h, ".home.arpa") {
		return true
	}
	ip := net.ParseIP(h)
	if ip == nil {
		return false
	}
	if ip.To4() != nil {
		return !isPublicIPv4(ip)
	}
	return !isPublicIPv6(ip)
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

// DecisionModelFields are the members of a decision model a scope stores. A
// model written through the API sets all thirteen. A record from before the
// settings were typed may set fewer, and agents receive exactly the members
// set: the daemon reads the object as a patch over its own configuration, so
// filling a missing member with a server default would change what it
// enforces.
type DecisionModelFields struct {
	Enabled           *bool     `json:"enabled,omitempty"`
	Provider          *string   `json:"provider,omitempty"`
	Endpoint          *string   `json:"endpoint,omitempty"`
	Model             *string   `json:"model,omitempty"`
	BlockThreshold    *float64  `json:"block_threshold,omitempty"`
	LogThreshold      *float64  `json:"log_threshold,omitempty"`
	TimeoutMs         *int      `json:"timeout_ms,omitempty"`
	FailMode          *string   `json:"fail_mode,omitempty"`
	TriggerMode       *string   `json:"trigger_mode,omitempty"`
	RequireSuspicious *bool     `json:"require_suspicious,omitempty"`
	EnabledHooks      *[]string `json:"enabled_hooks,omitempty"`
	URIAllowlist      *[]string `json:"uri_allowlist,omitempty"`
	URIExcludelist    *[]string `json:"uri_excludelist,omitempty"`
}

// wholeDecisionModel sets every member to the model's.
func wholeDecisionModel(m DecisionModel) DecisionModelFields {
	m = m.clone()
	return DecisionModelFields{
		Enabled: &m.Enabled, Provider: &m.Provider, Endpoint: &m.Endpoint, Model: &m.Model,
		BlockThreshold: &m.BlockThreshold, LogThreshold: &m.LogThreshold, TimeoutMs: &m.TimeoutMs,
		FailMode: &m.FailMode, TriggerMode: &m.TriggerMode, RequireSuspicious: &m.RequireSuspicious,
		EnabledHooks: &m.EnabledHooks, URIAllowlist: &m.URIAllowlist, URIExcludelist: &m.URIExcludelist,
	}
}

// Over is the model the members set take the place of the base's.
func (f DecisionModelFields) Over(base DecisionModel) DecisionModel {
	base = base.clone()
	if f.Enabled != nil {
		base.Enabled = *f.Enabled
	}
	if f.Provider != nil {
		base.Provider = *f.Provider
	}
	if f.Endpoint != nil {
		base.Endpoint = *f.Endpoint
	}
	if f.Model != nil {
		base.Model = *f.Model
	}
	if f.BlockThreshold != nil {
		base.BlockThreshold = *f.BlockThreshold
	}
	if f.LogThreshold != nil {
		base.LogThreshold = *f.LogThreshold
	}
	if f.TimeoutMs != nil {
		base.TimeoutMs = *f.TimeoutMs
	}
	if f.FailMode != nil {
		base.FailMode = *f.FailMode
	}
	if f.TriggerMode != nil {
		base.TriggerMode = *f.TriggerMode
	}
	if f.RequireSuspicious != nil {
		base.RequireSuspicious = *f.RequireSuspicious
	}
	if f.EnabledHooks != nil {
		base.EnabledHooks = slices.Clone(*f.EnabledHooks)
	}
	if f.URIAllowlist != nil {
		base.URIAllowlist = slices.Clone(*f.URIAllowlist)
	}
	if f.URIExcludelist != nil {
		base.URIExcludelist = slices.Clone(*f.URIExcludelist)
	}
	return base
}

// clone copies the members; a nil receiver (no model stored) stays nil.
func (f *DecisionModelFields) clone() *DecisionModelFields {
	if f == nil {
		return nil
	}
	out := DecisionModelFields{
		Enabled: clonePointer(f.Enabled), Provider: clonePointer(f.Provider), Endpoint: clonePointer(f.Endpoint), Model: clonePointer(f.Model),
		BlockThreshold: clonePointer(f.BlockThreshold), LogThreshold: clonePointer(f.LogThreshold), TimeoutMs: clonePointer(f.TimeoutMs),
		FailMode: clonePointer(f.FailMode), TriggerMode: clonePointer(f.TriggerMode), RequireSuspicious: clonePointer(f.RequireSuspicious),
	}
	for _, list := range []struct{ from, to **[]string }{
		{&f.EnabledHooks, &out.EnabledHooks}, {&f.URIAllowlist, &out.URIAllowlist}, {&f.URIExcludelist, &out.URIExcludelist},
	} {
		if *list.from != nil {
			copied := slices.Clone(**list.from)
			*list.to = &copied
		}
	}
	return &out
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

func (m DecisionModel) clone() DecisionModel {
	m.EnabledHooks = slices.Clone(m.EnabledHooks)
	m.URIAllowlist = slices.Clone(m.URIAllowlist)
	m.URIExcludelist = slices.Clone(m.URIExcludelist)
	return m
}

func validateDecisionModel(m DecisionModel) fieldProblems {
	return validateDecisionMembers(wholeDecisionModel(m))
}

// validateDecisionMembers checks each member that is set, on its own, and the
// rules that tie members together only when every member they need is set and
// valid: a log threshold above the block threshold, an enabled model without
// an endpoint. Lengths are of the values as sent, before any trimming.
func validateDecisionMembers(f DecisionModelFields) fieldProblems {
	var problems fieldProblems
	at := func(member string) string { return "/decision_model/" + member }
	if f.Provider != nil && !slices.Contains(decisionModelProviders, *f.Provider) {
		problems.add(at("provider"), FieldInvalidFormat, "must be one of "+strings.Join(decisionModelProviders, ", "))
	}
	if endpoint := f.Endpoint; endpoint != nil {
		switch trimmed := strings.TrimSpace(*endpoint); {
		case utf8.RuneCountInString(*endpoint) > MaxDecisionEndpointLength:
			problems.add(at("endpoint"), FieldTooLong, fmt.Sprintf("must be at most %d characters", MaxDecisionEndpointLength))
		case trimmed == "":
			if f.Enabled != nil && *f.Enabled {
				problems.add(at("endpoint"), FieldRequired, "is required when the decision model is enabled")
			}
		default:
			if problem := endpointProblem(trimmed); problem != "" {
				problems.add(at("endpoint"), FieldInvalidFormat, problem)
			}
		}
	}
	if f.Model != nil && utf8.RuneCountInString(*f.Model) > MaxDecisionModelLength {
		problems.add(at("model"), FieldTooLong, fmt.Sprintf("must be at most %d characters", MaxDecisionModelLength))
	}
	blockValid := f.BlockThreshold != nil && *f.BlockThreshold > 0 && *f.BlockThreshold <= 1
	if f.BlockThreshold != nil && !blockValid {
		problems.add(at("block_threshold"), FieldOutOfRange, "must be greater than 0 and at most 1")
	}
	if f.LogThreshold != nil {
		switch log := *f.LogThreshold; {
		case !(log >= 0 && log <= 1):
			problems.add(at("log_threshold"), FieldOutOfRange, "must be between 0 and 1")
		case blockValid && log > *f.BlockThreshold:
			problems.add(at("log_threshold"), FieldOutOfRange, "must not exceed block_threshold")
		}
	}
	if f.TimeoutMs != nil && (*f.TimeoutMs < MinDecisionTimeoutMs || *f.TimeoutMs > MaxDecisionTimeoutMs) {
		problems.add(at("timeout_ms"), FieldOutOfRange, fmt.Sprintf("must be between %d and %d", MinDecisionTimeoutMs, MaxDecisionTimeoutMs))
	}
	if f.FailMode != nil && *f.FailMode != "open" && *f.FailMode != "closed" {
		problems.add(at("fail_mode"), FieldInvalidFormat, "must be open or closed")
	}
	if f.TriggerMode != nil && !slices.Contains(decisionTriggerModes, *f.TriggerMode) {
		problems.add(at("trigger_mode"), FieldInvalidFormat, "must be one of "+strings.Join(decisionTriggerModes, ", "))
	}
	if f.EnabledHooks != nil {
		problems = append(problems, validateHooks(*f.EnabledHooks)...)
	}
	if f.URIAllowlist != nil {
		problems = append(problems, validatePatterns(at("uri_allowlist"), *f.URIAllowlist, MaxDecisionListEntries, MaxDecisionPatternBytes, false)...)
	}
	if f.URIExcludelist != nil {
		problems = append(problems, validatePatterns(at("uri_excludelist"), *f.URIExcludelist, MaxDecisionListEntries, MaxDecisionPatternBytes, false)...)
	}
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

// decisionModelMembers are the members a decision model must set when it is
// written: the API replaces the whole model, so none is left to a default.
var decisionModelMembers = []string{"enabled", "provider", "endpoint", "model", "block_threshold", "log_threshold", "timeout_ms",
	"fail_mode", "trigger_mode", "require_suspicious", "enabled_hooks", "uri_allowlist", "uri_excludelist"}

// parseDecisionModelInput reads a DecisionModelInput from its raw JSON. Every
// member is decoded on its own, so one response reports everything wrong with
// the request: members that are missing, members of the wrong type, and, for
// the members that did decode, values that are not valid. Rules that tie
// members together are applied only when the members they need decoded.
// Values are checked as sent, so pointers index the client's own entries;
// only a model with no problem is normalized: text trimmed, the endpoint
// written canonically (see canonicalEndpoint), URI patterns without blanks or
// repeats, hooks sorted. Nothing is filled in with a provider's defaults: an
// enabled model names its endpoint, and a disabled one may leave endpoint and
// model empty.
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
	var f DecisionModelFields
	f.Enabled = decodeMember[bool](members, "enabled", "true or false", &problems)
	f.Provider = decodeMember[string](members, "provider", "a string", &problems)
	f.Endpoint = decodeMember[string](members, "endpoint", "a string", &problems)
	f.Model = decodeMember[string](members, "model", "a string", &problems)
	f.BlockThreshold = decodeMember[float64](members, "block_threshold", "a number", &problems)
	f.LogThreshold = decodeMember[float64](members, "log_threshold", "a number", &problems)
	f.TimeoutMs = decodeMember[int](members, "timeout_ms", "an integer", &problems)
	f.FailMode = decodeMember[string](members, "fail_mode", "a string", &problems)
	f.TriggerMode = decodeMember[string](members, "trigger_mode", "a string", &problems)
	f.RequireSuspicious = decodeMember[bool](members, "require_suspicious", "true or false", &problems)
	f.EnabledHooks = decodeMember[[]string](members, "enabled_hooks", "an array of strings", &problems)
	f.URIAllowlist = decodeMember[[]string](members, "uri_allowlist", "an array of strings", &problems)
	f.URIExcludelist = decodeMember[[]string](members, "uri_excludelist", "an array of strings", &problems)
	problems = append(problems, validateDecisionMembers(f)...)
	if len(problems) > 0 {
		return DecisionModel{}, problems
	}
	m := f.Over(DecisionModel{})
	m.Endpoint = canonicalEndpoint(m.Endpoint)
	m.Model = strings.TrimSpace(m.Model)
	slices.Sort(m.EnabledHooks)
	m.URIAllowlist = normalizePatterns(m.URIAllowlist)
	m.URIExcludelist = normalizePatterns(m.URIExcludelist)
	return m, nil
}

// decodeMember decodes one member of the request, recording why it cannot be:
// it is missing or null, or of the wrong type.
func decodeMember[T any](members map[string]json.RawMessage, name, kind string, problems *fieldProblems) *T {
	path := "/decision_model/" + name
	raw, present := members[name]
	if !present || bytes.Equal(raw, []byte("null")) {
		problems.add(path, FieldRequired, "is required")
		return nil
	}
	var value T
	if json.Unmarshal(raw, &value) != nil {
		problems.add(path, FieldInvalidType, "must be "+kind)
		return nil
	}
	return &value
}

// canonicalEndpoint is the one spelling a valid endpoint is stored and
// compared in: trimmed, and written the way net/url writes the URL it parses
// (scheme in lower case, host as sent). An endpoint a client sends twice in
// different spellings is then the same value, and agents receive it unchanged.
func canonicalEndpoint(endpoint string) string {
	endpoint = strings.TrimSpace(endpoint)
	if parsed, err := url.Parse(endpoint); err == nil {
		return parsed.String()
	}
	return endpoint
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

// ReadDecisionModelFields reads a stored decision model, member by member: a
// member that is missing, null or of the wrong type is not set. Every writer
// stores well-typed members, so this only decides what a hand-edited row means.
func ReadDecisionModelFields(raw []byte) DecisionModelFields {
	var members map[string]json.RawMessage
	if json.Unmarshal(raw, &members) != nil {
		return DecisionModelFields{}
	}
	return DecisionModelFields{
		Enabled:           readMember[bool](members, "enabled"),
		Provider:          readMember[string](members, "provider"),
		Endpoint:          readMember[string](members, "endpoint"),
		Model:             readMember[string](members, "model"),
		BlockThreshold:    readMember[float64](members, "block_threshold"),
		LogThreshold:      readMember[float64](members, "log_threshold"),
		TimeoutMs:         readMember[int](members, "timeout_ms"),
		FailMode:          readMember[string](members, "fail_mode"),
		TriggerMode:       readMember[string](members, "trigger_mode"),
		RequireSuspicious: readMember[bool](members, "require_suspicious"),
		EnabledHooks:      readMember[[]string](members, "enabled_hooks"),
		URIAllowlist:      readMember[[]string](members, "uri_allowlist"),
		URIExcludelist:    readMember[[]string](members, "uri_excludelist"),
	}
}

func readMember[T any](members map[string]json.RawMessage, name string) *T {
	var value *T
	if json.Unmarshal(members[name], &value) != nil {
		return nil
	}
	return value
}
