package control

import (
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

// DecisionModelInput is a decision model as a request sets it, whole.
// APIKey is refused unless blank: upstream API keys are configured on each
// host daemon, and a request that sends one is told so rather than having it
// ignored.
type DecisionModelInput struct {
	DecisionModel
	APIKey string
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

func cloneDecisionModel(m *DecisionModel) *DecisionModel {
	if m == nil {
		return nil
	}
	copied := m.clone()
	return &copied
}

// validateDecisionModel checks a model against the rules every stored model
// meets, reporting each member that breaks one. The log threshold is held
// against the block threshold only when the block threshold is valid. Lengths
// are of the values as given, before any trimming.
func validateDecisionModel(m DecisionModel) fieldProblems {
	var problems fieldProblems
	at := func(member string) string { return "/decision_model/" + member }
	if !slices.Contains(decisionModelProviders, m.Provider) {
		problems.add(at("provider"), FieldInvalidFormat, "must be one of "+strings.Join(decisionModelProviders, ", "))
	}
	switch trimmed := strings.TrimSpace(m.Endpoint); {
	case utf8.RuneCountInString(m.Endpoint) > MaxDecisionEndpointLength:
		problems.add(at("endpoint"), FieldTooLong, fmt.Sprintf("must be at most %d characters", MaxDecisionEndpointLength))
	case trimmed == "":
		if m.Enabled {
			problems.add(at("endpoint"), FieldRequired, "is required when the decision model is enabled")
		}
	default:
		if problem := endpointProblem(trimmed); problem != "" {
			problems.add(at("endpoint"), FieldInvalidFormat, problem)
		}
	}
	if utf8.RuneCountInString(m.Model) > MaxDecisionModelLength {
		problems.add(at("model"), FieldTooLong, fmt.Sprintf("must be at most %d characters", MaxDecisionModelLength))
	}
	blockValid := m.BlockThreshold > 0 && m.BlockThreshold <= 1
	if !blockValid {
		problems.add(at("block_threshold"), FieldOutOfRange, "must be greater than 0 and at most 1")
	}
	switch log := m.LogThreshold; {
	case !(log >= 0 && log <= 1):
		problems.add(at("log_threshold"), FieldOutOfRange, "must be between 0 and 1")
	case blockValid && log > m.BlockThreshold:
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
	problems = append(problems, validateHooks(m.EnabledHooks)...)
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
	if err := ValidateHTTPURL(endpoint); err != nil {
		return err.Error()
	}
	parsed, _ := url.Parse(endpoint)
	switch {
	case parsed.Scheme != "https":
		return "must be an https:// URL"
	case parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" || strings.ContainsAny(endpoint, "?#"):
		return "must not contain a query or fragment"
	case isDisallowedCloudEndpointHost(parsed.Hostname()):
		return "must be a public host, not a loopback, private or link-local one"
	}
	return ""
}

// parse is the model an input sets, or everything wrong with it: an API key,
// and every value a stored model may not hold. Values are checked as sent, so
// pointers index the client's own entries; only a model with no problem is
// normalized: text trimmed, the endpoint written canonically (see
// canonicalEndpoint), URI patterns without blanks or repeats, hooks sorted.
// Nothing is filled in with a provider's defaults: an enabled model names its
// endpoint, and a disabled one may leave endpoint and model empty.
func (in DecisionModelInput) parse() (DecisionModel, fieldProblems) {
	var problems fieldProblems
	if strings.TrimSpace(in.APIKey) != "" {
		problems.add("/decision_model/api_key", FieldNotAllowed, "must be configured on each host daemon (OHMYRASP_DECISION_MODEL_API_KEY), never here")
	}
	if problems = append(problems, validateDecisionModel(in.DecisionModel)...); len(problems) > 0 {
		return DecisionModel{}, problems
	}
	m := in.clone()
	m.Endpoint = canonicalEndpoint(m.Endpoint)
	m.Model = strings.TrimSpace(m.Model)
	slices.Sort(m.EnabledHooks)
	m.URIAllowlist = normalizePatterns(m.URIAllowlist)
	m.URIExcludelist = normalizePatterns(m.URIExcludelist)
	return m, nil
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
