package control

import (
	"fmt"
	"net"
	"strings"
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
	MaxDecisionEndpointLength           = 2048
	MaxDecisionModelLength              = 200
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
