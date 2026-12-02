package control

import (
	"context"
	"fmt"
	"math"
	"net"
	"net/url"
	"sort"
	"strings"
	"time"
)

const (
	SettingKeyDecisionModel             = "protection.decision_model"
	DefaultDecisionModelProvider        = "jev"
	DefaultDecisionModelEndpoint        = "https://api.typesafe.ai/v1/systemone"
	DefaultDecisionModelModel           = "jev-latest"
	DefaultOpenAIDecisionsModelEndpoint = "https://api.openai.com/v1/decisions"
	DefaultOpenAIDecisionsModelName     = "gpt-6-luna"
	DefaultBlockThreshold               = 0.85
	DefaultLogThreshold                 = 0.50
	DefaultDecisionTimeoutMs            = 1500
	MinDecisionTimeoutMs                = 100
	MaxDecisionTimeoutMs                = 15000
	MaxDecisionListEntries              = 128
	MaxDecisionPatternBytes             = 256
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

var semanticDecisionHookSet = func() map[string]bool {
	m := make(map[string]bool, len(SemanticDecisionHooks))
	for _, h := range SemanticDecisionHooks {
		m[h] = true
	}
	return m
}()

func MovedApplicationSettingKeys() []string {
	return []string{
		"alerts.delivery",
		"dependency.vulnerability_policy",
		"protection.allowlist",
		SettingKeyDecisionModel,
		"protection.hardening",
	}
}

func DefaultApplicationSettings(appID string, environmentID string, now time.Time) []ApplicationSetting {
	settings := make([]ApplicationSetting, 0, len(MovedApplicationSettingKeys()))
	for _, key := range MovedApplicationSettingKeys() {
		// Do not seed a synthetic disabled protection.decision_model row on new apps so
		// unconfigured cloud apps never overwrite a host-daemon's local startup scorer.
		if key == SettingKeyDecisionModel {
			continue
		}
		settings = append(settings, DefaultApplicationSetting(appID, environmentID, key, now))
	}
	return settings
}

func DefaultApplicationSetting(appID string, environmentID string, key string, now time.Time) ApplicationSetting {
	return ApplicationSetting{
		ApplicationID: strings.TrimSpace(appID),
		EnvironmentID: strings.TrimSpace(environmentID),
		Key:           normalizeSettingKey(key),
		Value:         DefaultApplicationSettingValue(key),
		UpdatedBy:     "system",
		UpdatedAt:     now,
	}
}

func DefaultApplicationSettingValue(key string) map[string]any {
	switch normalizeSettingKey(key) {
	case "alerts.delivery":
		return map[string]any{"interval_seconds": 300}
	case "dependency.vulnerability_policy":
		return map[string]any{"fail_on_severity": "critical", "block_known_exploited": true}
	case "protection.allowlist":
		return map[string]any{"enabled": false, "mode": "monitor", "entries": []string{}}
	case "protection.hardening":
		return map[string]any{"mode": "monitor", "block_reflection_abuse": true, "block_process_execution": true, "outside_request": "block"}
	case SettingKeyDecisionModel:
		return DefaultDecisionModelSettingValue()
	default:
		return map[string]any{}
	}
}

func DefaultDecisionModelSettingValue() map[string]any {
	hooks := make([]string, len(SemanticDecisionHooks))
	copy(hooks, SemanticDecisionHooks)
	return map[string]any{
		"enabled":            false,
		"provider":           DefaultDecisionModelProvider,
		"endpoint":           DefaultDecisionModelEndpoint,
		"model":              DefaultDecisionModelModel,
		"block_threshold":    DefaultBlockThreshold,
		"log_threshold":      DefaultLogThreshold,
		"timeout_ms":         DefaultDecisionTimeoutMs,
		"fail_mode":          "open",
		"trigger_mode":       "suspicious_miss",
		"require_suspicious": true,
		"enabled_hooks":      hooks,
		"uri_allowlist":      []string{},
		"uri_excludelist":    []string{},
	}
}

func (s *MemoryStore) attachSavedDecisionModelLocked(settings map[string]ApplicationSetting, appID string, environmentID string) {
	_, appSaved := s.applicationSettings[applicationSettingMapKey(appID, "", SettingKeyDecisionModel)]
	envSaved := false
	if environmentID != "" {
		_, envSaved = s.applicationSettings[applicationSettingMapKey(appID, environmentID, SettingKeyDecisionModel)]
	}
	if appSaved || envSaved {
		settings[SettingKeyDecisionModel] = s.effectiveApplicationSettingLocked(appID, environmentID, SettingKeyDecisionModel)
	}
}

func ApplicationConfigFromSettings(settings map[string]ApplicationSetting) ApplicationConfig {
	var decisionModel map[string]any
	if setting, ok := settings[SettingKeyDecisionModel]; ok && setting.Value != nil {
		decisionModel = MaskDecisionModelSetting(setting.Value)
	}
	return ApplicationConfig{
		Allowlist:                     valueForApplicationConfig(settings, "protection.allowlist"),
		Hardening:                     valueForApplicationConfig(settings, "protection.hardening"),
		DecisionModel:                 decisionModel,
		AlertDelivery:                 valueForApplicationConfig(settings, "alerts.delivery"),
		DependencyVulnerabilityPolicy: valueForApplicationConfig(settings, "dependency.vulnerability_policy"),
	}
}

func valueForApplicationConfig(settings map[string]ApplicationSetting, key string) map[string]any {
	if setting, ok := settings[normalizeSettingKey(key)]; ok && setting.Value != nil {
		return copyStringAnyMap(setting.Value)
	}
	return DefaultApplicationSettingValue(key)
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

// MarkDecisionModelInheritance annotates ApplicationSetting.Inherited for
// environment-scoped protection.decision_model settings so callers can distinguish
// an environment override from an inherited application override or host defaults.
// Application-scoped settings never carry Inherited (UpdatedBy=="system" marks defaults).
func MarkDecisionModelInheritance(setting *ApplicationSetting, environmentID string, appSaved bool, envSaved bool) {
	if setting == nil || normalizeSettingKey(setting.Key) != SettingKeyDecisionModel {
		return
	}
	if environmentID == "" {
		setting.Inherited = nil
		return
	}
	if envSaved {
		setting.Inherited = nil
	} else if appSaved {
		setting.Inherited = []string{"application"}
	} else {
		setting.Inherited = []string{"host_default"}
	}
}

func (s *MemoryStore) DeleteApplicationSetting(_ context.Context, actorID string, appID string, environmentID string, key string) error {
	appID = strings.TrimSpace(appID)
	environmentID = strings.TrimSpace(environmentID)
	key = normalizeSettingKey(key)
	if appID == "" {
		return fmt.Errorf("%w: application id is required", ErrInvalid)
	}
	if !isApplicationScopedSetting(key) {
		return fmt.Errorf("%w: setting key is not application-scoped", ErrInvalid)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.applications[appID]; !ok {
		return ErrNotFound
	}
	if environmentID != "" {
		env, ok := s.environments[environmentID]
		if !ok || env.ApplicationID != appID {
			return ErrNotFound
		}
	}
	delete(s.applicationSettings, applicationSettingMapKey(appID, environmentID, key))
	s.audit(actorID, "application_settings.delete", appID, map[string]any{"environment_id": environmentID, "key": key})
	return nil
}

// MaskDecisionModelSetting returns a non-secret copy of protection.decision_model:
// upstream API keys stay host-daemon-local, so any legacy stored api_key is stripped,
// api_key_configured is always false, and endpoints have userinfo/query/fragment removed
// (or are cleared when malformed or non-https).
func MaskDecisionModelSetting(value map[string]any) map[string]any {
	out := copyStringAnyMap(value)
	if out == nil {
		out = DefaultDecisionModelSettingValue()
	}
	delete(out, "api_key")
	delete(out, "clear_api_key")
	out["api_key_configured"] = false
	if rawEp, exists := out["endpoint"]; exists {
		ep, ok := rawEp.(string)
		if !ok {
			out["endpoint"] = ""
		} else {
			trimmed := strings.TrimSpace(ep)
			if trimmed == "" {
				out["endpoint"] = ""
			} else if parsed, err := url.Parse(trimmed); err != nil || strings.ToLower(parsed.Scheme) != "https" || strings.TrimSpace(parsed.Hostname()) == "" {
				out["endpoint"] = ""
			} else {
				parsed.User = nil
				parsed.RawQuery = ""
				parsed.ForceQuery = false
				parsed.Fragment = ""
				parsed.RawFragment = ""
				out["endpoint"] = parsed.String()
			}
		}
	}
	return out
}

// MergeDecisionModelSecret strips secret fields from cloud protection.decision_model
// settings so upstream API keys stay strictly host-daemon-local and are never persisted
// in the control plane database or distributed over agent policy pulls.
func MergeDecisionModelSecret(next map[string]any, _ map[string]any) {
	if next == nil {
		return
	}
	delete(next, "api_key")
	delete(next, "clear_api_key")
	delete(next, "api_key_configured")
}

func normalizedOrigin(raw string) string {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed.Host == "" || parsed.User != nil {
		return ""
	}
	scheme := strings.ToLower(parsed.Scheme)
	host := strings.ToLower(parsed.Hostname())
	port := parsed.Port()
	if port == "" {
		if scheme == "https" {
			port = "443"
		} else if scheme == "http" {
			port = "80"
		}
	}
	if port == "" {
		return ""
	}
	return scheme + "://" + net.JoinHostPort(host, port)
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

// ValidateApplicationSettingValue checks and normalizes application settings read by agents/daemons.
func ValidateApplicationSettingValue(key string, value map[string]any) error {
	switch normalizeSettingKey(key) {
	case "protection.hardening":
		return validateHardeningSettingValue(value)
	case SettingKeyDecisionModel:
		return validateDecisionModelSettingValue(value)
	default:
		return nil
	}
}

func validateHardeningSettingValue(value map[string]any) error {
	raw, ok := value["outside_request"]
	if !ok {
		return nil
	}
	if raw == nil {
		delete(value, "outside_request")
		return nil
	}
	text, isString := raw.(string)
	normalized := ParseOutsideRequest(text)
	if !isString || normalized == "" {
		return fmt.Errorf("%w: protection.hardening outside_request must be block, log or null", ErrInvalid)
	}
	value["outside_request"] = normalized
	return nil
}

func validateDecisionModelSettingValue(value map[string]any) error {
	if value == nil {
		return fmt.Errorf("%w: protection.decision_model value is required", ErrInvalid)
	}
	delete(value, "api_key_configured")

	enabled, err := optBool(value, "enabled", false)
	if err != nil {
		return err
	}
	value["enabled"] = enabled

	provider, err := optString(value, "provider", DefaultDecisionModelProvider)
	if err != nil {
		return err
	}
	provider = strings.ToLower(strings.TrimSpace(provider))
	if provider == "" {
		provider = DefaultDecisionModelProvider
	}
	switch provider {
	case "jev", "openai_decisions", "generic_http", "openai_compatible":
	default:
		return fmt.Errorf("%w: protection.decision_model provider must be jev, openai_decisions, generic_http, or openai_compatible", ErrInvalid)
	}
	value["provider"] = provider

	defaultEndpoint := ""
	if provider == "jev" {
		defaultEndpoint = DefaultDecisionModelEndpoint
	} else if provider == "openai_decisions" {
		defaultEndpoint = DefaultOpenAIDecisionsModelEndpoint
	}
	endpoint, err := optString(value, "endpoint", defaultEndpoint)
	if err != nil {
		return err
	}
	endpoint = strings.TrimSpace(endpoint)
	if endpoint == "" {
		endpoint = defaultEndpoint
	}
	if endpoint != "" {
		parsed, parseErr := url.Parse(endpoint)
		if parseErr != nil || parsed.Scheme != "https" || strings.TrimSpace(parsed.Hostname()) == "" {
			return fmt.Errorf("%w: protection.decision_model cloud endpoint must be a valid https:// URL", ErrInvalid)
		}
		if parsed.User != nil {
			return fmt.Errorf("%w: protection.decision_model cloud endpoint cannot contain embedded credentials", ErrInvalid)
		}
		if parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" || parsed.RawFragment != "" || strings.ContainsAny(endpoint, "?#") {
			return fmt.Errorf("%w: protection.decision_model cloud endpoint cannot contain query parameters or fragments", ErrInvalid)
		}
		if isDisallowedCloudEndpointHost(parsed.Hostname()) {
			return fmt.Errorf("%w: protection.decision_model cloud endpoint cannot target loopback, private, or link-local hosts (configure local scorers on the host daemon directly)", ErrInvalid)
		}
	} else if enabled {
		return fmt.Errorf("%w: protection.decision_model endpoint is required when enabled", ErrInvalid)
	}
	value["endpoint"] = endpoint

	defaultModel := ""
	if provider == "jev" {
		defaultModel = DefaultDecisionModelModel
	} else if provider == "openai_decisions" {
		defaultModel = DefaultOpenAIDecisionsModelName
	}
	model, err := optString(value, "model", defaultModel)
	if err != nil {
		return err
	}
	model = strings.TrimSpace(model)
	if model == "" {
		model = defaultModel
	}
	value["model"] = model

	if rawKey, exists := value["api_key"]; exists && rawKey != nil {
		keyStr, ok := rawKey.(string)
		if !ok {
			return fmt.Errorf("%w: protection.decision_model api_key must be a string", ErrInvalid)
		}
		if strings.TrimSpace(keyStr) != "" {
			return fmt.Errorf("%w: protection.decision_model upstream api_key must be configured on each host daemon (OHMYRASP_DECISION_MODEL_API_KEY), not stored in the cloud control plane", ErrInvalid)
		}
	}
	delete(value, "api_key")
	delete(value, "clear_api_key")

	blockThreshold, err := optFloat(value, "block_threshold", DefaultBlockThreshold)
	if err != nil {
		return err
	}
	if math.IsNaN(blockThreshold) || math.IsInf(blockThreshold, 0) {
		return fmt.Errorf("%w: protection.decision_model block_threshold must be in (0, 1]", ErrInvalid)
	}
	blockThreshold = math.Round(blockThreshold*10000) / 10000
	if blockThreshold <= 0 || blockThreshold > 1 {
		return fmt.Errorf("%w: protection.decision_model block_threshold must be in (0, 1]", ErrInvalid)
	}
	value["block_threshold"] = blockThreshold

	logThreshold, err := optFloat(value, "log_threshold", DefaultLogThreshold)
	if err != nil {
		return err
	}
	if math.IsNaN(logThreshold) || math.IsInf(logThreshold, 0) {
		return fmt.Errorf("%w: protection.decision_model log_threshold must be in [0, 1]", ErrInvalid)
	}
	logThreshold = math.Round(logThreshold*10000) / 10000
	if logThreshold < 0 || logThreshold > 1 {
		return fmt.Errorf("%w: protection.decision_model log_threshold must be in [0, 1]", ErrInvalid)
	}
	if logThreshold > blockThreshold {
		return fmt.Errorf("%w: protection.decision_model log_threshold must not exceed block_threshold", ErrInvalid)
	}
	value["log_threshold"] = logThreshold

	timeoutFloat, err := optFloat(value, "timeout_ms", DefaultDecisionTimeoutMs)
	if err != nil {
		return err
	}
	timeoutMs := int(math.Round(timeoutFloat))
	if timeoutMs < MinDecisionTimeoutMs || timeoutMs > MaxDecisionTimeoutMs {
		return fmt.Errorf("%w: protection.decision_model timeout_ms must be between %d and %d", ErrInvalid, MinDecisionTimeoutMs, MaxDecisionTimeoutMs)
	}
	value["timeout_ms"] = timeoutMs

	failMode, err := optString(value, "fail_mode", "open")
	if err != nil {
		return err
	}
	failMode = strings.ToLower(strings.TrimSpace(failMode))
	if failMode == "" {
		failMode = "open"
	}
	if failMode != "open" && failMode != "closed" {
		return fmt.Errorf("%w: protection.decision_model fail_mode must be open or closed", ErrInvalid)
	}
	value["fail_mode"] = failMode

	triggerMode, err := optString(value, "trigger_mode", "suspicious_miss")
	if err != nil {
		return err
	}
	triggerMode = strings.ToLower(strings.TrimSpace(triggerMode))
	if triggerMode == "" {
		triggerMode = "suspicious_miss"
	}
	switch triggerMode {
	case "suspicious_miss", "adjudicate_findings", "both":
	default:
		return fmt.Errorf("%w: protection.decision_model trigger_mode must be suspicious_miss, adjudicate_findings, or both", ErrInvalid)
	}
	value["trigger_mode"] = triggerMode

	reqSusp, err := optBool(value, "require_suspicious", true)
	if err != nil {
		return err
	}
	value["require_suspicious"] = reqSusp

	hooks, err := optStringSlice(value, "enabled_hooks")
	if err != nil {
		return err
	}
	normalizedHooks, err := normalizeDecisionHooks(hooks)
	if err != nil {
		return err
	}
	value["enabled_hooks"] = normalizedHooks

	uriAllow, err := optStringSlice(value, "uri_allowlist")
	if err != nil {
		return err
	}
	normalizedAllow, err := normalizeDecisionPatterns(uriAllow, "uri_allowlist")
	if err != nil {
		return err
	}
	value["uri_allowlist"] = normalizedAllow

	uriExclude, err := optStringSlice(value, "uri_excludelist")
	if err != nil {
		return err
	}
	normalizedExclude, err := normalizeDecisionPatterns(uriExclude, "uri_excludelist")
	if err != nil {
		return err
	}
	value["uri_excludelist"] = normalizedExclude

	// Strip any unknown or daemon-local keys (such as cache_ttl_secs/cache_max_entries).
	allowedKeys := map[string]bool{
		"enabled":            true,
		"provider":           true,
		"endpoint":           true,
		"model":              true,
		"block_threshold":    true,
		"log_threshold":      true,
		"timeout_ms":         true,
		"fail_mode":          true,
		"trigger_mode":       true,
		"require_suspicious": true,
		"enabled_hooks":      true,
		"uri_allowlist":      true,
		"uri_excludelist":    true,
	}
	for k := range value {
		if !allowedKeys[k] {
			delete(value, k)
		}
	}
	return nil
}

func normalizeDecisionHooks(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return []string{}, nil
	}
	seen := make(map[string]bool, len(raw))
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		token := strings.ToLower(strings.TrimSpace(item))
		if token == "" {
			continue
		}
		if token == "*" || token == "all" {
			return append([]string(nil), SemanticDecisionHooks...), nil
		}
		if !semanticDecisionHookSet[token] {
			return nil, fmt.Errorf("%w: protection.decision_model unsupported semantic hook %q", ErrInvalid, item)
		}
		if !seen[token] {
			seen[token] = true
			out = append(out, token)
		}
	}
	sort.Strings(out)
	return out, nil
}

func normalizeDecisionPatterns(raw []string, field string) ([]string, error) {
	if len(raw) == 0 {
		return []string{}, nil
	}
	seen := make(map[string]bool, len(raw))
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		trimmed := strings.TrimSpace(item)
		if trimmed == "" || seen[trimmed] {
			continue
		}
		if len(trimmed) > MaxDecisionPatternBytes {
			return nil, fmt.Errorf("%w: protection.decision_model %s entry exceeds %d bytes", ErrInvalid, field, MaxDecisionPatternBytes)
		}
		for i := 0; i < len(trimmed); i++ {
			if trimmed[i] < 0x20 || trimmed[i] == 0x7f {
				return nil, fmt.Errorf("%w: protection.decision_model %s entry contains control characters", ErrInvalid, field)
			}
		}
		seen[trimmed] = true
		out = append(out, trimmed)
		if len(out) > MaxDecisionListEntries {
			return nil, fmt.Errorf("%w: protection.decision_model %s exceeds %d entries", ErrInvalid, field, MaxDecisionListEntries)
		}
	}
	return out, nil
}

func optBool(m map[string]any, key string, fallback bool) (bool, error) {
	raw, exists := m[key]
	if !exists || raw == nil {
		return fallback, nil
	}
	v, ok := raw.(bool)
	if !ok {
		return false, fmt.Errorf("%w: protection.decision_model %s must be a boolean", ErrInvalid, key)
	}
	return v, nil
}

func optString(m map[string]any, key string, fallback string) (string, error) {
	raw, exists := m[key]
	if !exists || raw == nil {
		return fallback, nil
	}
	v, ok := raw.(string)
	if !ok {
		return "", fmt.Errorf("%w: protection.decision_model %s must be a string", ErrInvalid, key)
	}
	return v, nil
}

func optFloat(m map[string]any, key string, fallback float64) (float64, error) {
	raw, exists := m[key]
	if !exists || raw == nil {
		return fallback, nil
	}
	switch v := raw.(type) {
	case float64:
		return v, nil
	case float32:
		return float64(v), nil
	case int:
		return float64(v), nil
	case int64:
		return float64(v), nil
	default:
		return 0, fmt.Errorf("%w: protection.decision_model %s must be a number", ErrInvalid, key)
	}
}

func optStringSlice(m map[string]any, key string) ([]string, error) {
	raw, exists := m[key]
	if !exists || raw == nil {
		return []string{}, nil
	}
	switch v := raw.(type) {
	case []string:
		return append([]string(nil), v...), nil
	case []any:
		out := make([]string, 0, len(v))
		for _, elem := range v {
			s, ok := elem.(string)
			if !ok {
				return nil, fmt.Errorf("%w: protection.decision_model %s entries must be strings", ErrInvalid, key)
			}
			out = append(out, s)
		}
		return out, nil
	default:
		return nil, fmt.Errorf("%w: protection.decision_model %s must be an array of strings", ErrInvalid, key)
	}
}
