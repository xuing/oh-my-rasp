package httpapi

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/generated"
)

const redactedMarker = "<REDACTED>"

var (
	exportPemPattern             = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)`)
	exportBearerPattern          = regexp.MustCompile(`(?i)\b((?:bearer|basic)\s+)[A-Za-z0-9._~+/=-]+`)
	exportUrlCredPattern         = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)[^/\s@:]+:[^/\s@]*@`)
	exportQueryAssignmentPattern = regexp.MustCompile(`(?i)([?&](?:JSESSIONID|password|passwd|api_key|secret_key)["']?\s*[:=]\s*)(?:"(?:\\.|[^"\\])*(?:"|$)|'(?:\\.|[^'\\])*(?:'|$)|[^\s&;,"'<>}\]]+)`)
	exportAssignmentPattern      = regexp.MustCompile(`(?i)\b((?:JSESSIONID|password|passwd|api_key|secret_key)["']?\s*[:=]\s*)(?:"(?:\\.|[^"\\])*(?:"|$)|'(?:\\.|[^'\\])*(?:'|$)|[^\s;,"'<>}\]]+)`)
	exportJwtPattern             = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]*\.eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]+`)
	exportAwsKeyPattern          = regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)
	exportEmailPattern           = regexp.MustCompile(`\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b`)
	exportCaseSlugPattern        = regexp.MustCompile(`[^a-z0-9_-]+`)
)

func isSensitiveExportKey(key string) bool {
	lower := strings.ToLower(strings.TrimSpace(key))
	for _, token := range []string{
		"authorization", "cookie", "set-cookie", "x-api-key", "api_key", "apikey",
		"password", "passwd", "secret", "token", "access_token", "refresh_token",
		"private_key", "credential", "session", "auth",
	} {
		if strings.Contains(lower, token) {
			return true
		}
	}
	return false
}

func redactExportString(input string, fieldPath string, redacted map[string]struct{}) string {
	out := input
	apply := func(re *regexp.Regexp, repl string) {
		if re.MatchString(out) {
			out = re.ReplaceAllString(out, repl)
			redacted[fieldPath] = struct{}{}
		}
	}
	apply(exportPemPattern, "<REDACTED>")
	apply(exportBearerPattern, "${1}<REDACTED>")
	apply(exportUrlCredPattern, "${1}<REDACTED>@")
	apply(exportQueryAssignmentPattern, "${1}<REDACTED>")
	apply(exportAssignmentPattern, "${1}<REDACTED>")
	apply(exportJwtPattern, "<REDACTED>")
	apply(exportAwsKeyPattern, "<REDACTED>")
	apply(exportEmailPattern, "<REDACTED>")
	return out
}

func redactExportValue(val any, path string, redacted map[string]struct{}, depth int) any {
	if depth > 8 {
		redacted[path] = struct{}{}
		return nil
	}
	switch v := val.(type) {
	case string:
		return redactExportString(v, path, redacted)
	case map[string]any:
		out := make(map[string]any, len(v))
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			safeKey := redactExportString(k, path, redacted)
			childPath := safeKey
			if path != "" {
				childPath = path + "." + safeKey
			}
			if isSensitiveExportKey(k) {
				out[safeKey] = redactedMarker
				redacted[childPath] = struct{}{}
				continue
			}
			out[safeKey] = redactExportValue(v[k], childPath, redacted, depth+1)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = redactExportValue(item, fmt.Sprintf("%s[%d]", path, i), redacted, depth+1)
		}
		return out
	case []string:
		out := make([]string, len(v))
		for i, item := range v {
			out[i] = redactExportString(item, fmt.Sprintf("%s[%d]", path, i), redacted)
		}
		return out
	default:
		return v
	}
}

func sanitizeCaseName(raw string, eventID string, kind string) string {
	candidate := strings.ToLower(strings.TrimSpace(raw))
	if candidate == "" {
		candidate = fmt.Sprintf("feedback-%s-%s", kind, eventID)
	}
	candidate = exportCaseSlugPattern.ReplaceAllString(candidate, "-")
	candidate = strings.Trim(candidate, "-")
	if candidate == "" {
		candidate = "feedback-case"
	}
	if len(candidate) > 80 {
		candidate = candidate[:80]
	}
	return candidate
}

func canonicalRuleFamily(algorithm string) string {
	canonical := control.CanonicalAlgorithm(algorithm)
	if canonical != "" {
		return canonical
	}
	return strings.TrimSpace(algorithm)
}

func buildTomlPreview(kind, ruleFamily, hook, caseName, message string, attrs map[string]any) string {
	var b strings.Builder
	b.WriteString("# Exported sanitized feedback regression case (verified secret-free)\n")
	b.WriteString("[[case]]\n")
	fmt.Fprintf(&b, "name = %q\n", caseName)
	fmt.Fprintf(&b, "kind = %q\n", kind)
	if hook != "" {
		fmt.Fprintf(&b, "hook = %q\n", hook)
	}
	if ruleFamily != "" {
		fmt.Fprintf(&b, "rule_family = %q\n", ruleFamily)
	}
	if kind == "benign" {
		b.WriteString("expect = \"allow\"\n")
	} else {
		b.WriteString("expect = \"match\"\n")
	}
	if message != "" {
		fmt.Fprintf(&b, "note = %q\n", message)
	}
	for _, key := range []string{"uri", "request_uri", "method", "query", "payload", "command", "path", "url", "expression"} {
		if raw, ok := attrs[key]; ok {
			if s, ok := raw.(string); ok && strings.TrimSpace(s) != "" {
				fmt.Fprintf(&b, "%s = %q\n", key, s)
			}
		}
	}
	return b.String()
}

func buildEventCaseExport(event control.SecurityEvent, req generated.EventCaseExportRequest) (generated.EventCaseExportResponse, error) {
	kind := strings.ToLower(strings.TrimSpace(string(req.Kind)))
	if kind != "benign" && kind != "attack" {
		return generated.EventCaseExportResponse{}, fmt.Errorf("%w: kind must be benign or attack", control.ErrInvalid)
	}
	redactedSet := make(map[string]struct{})
	sanitizedMessage := redactExportString(event.Message, "message", redactedSet)
	sanitizedAttrs := map[string]any{}
	if event.Attributes != nil {
		if m, ok := redactExportValue(event.Attributes, "attributes", redactedSet, 0).(map[string]any); ok {
			sanitizedAttrs = m
		}
	}
	event.Hook = redactExportString(event.Hook, "hook", redactedSet)
	event.Algorithm = redactExportString(event.Algorithm, "algorithm", redactedSet)
	event.Severity = redactExportString(event.Severity, "severity", redactedSet)
	caseName := sanitizeCaseName(redactExportString(stringFromPointer(req.CaseName), "case_name", redactedSet), event.ID, kind)
	ruleFamily := canonicalRuleFamily(event.Algorithm)
	redactedFields := make([]string, 0, len(redactedSet))
	for k := range redactedSet {
		redactedFields = append(redactedFields, k)
	}
	sort.Strings(redactedFields)

	sanitizedCase := map[string]any{
		"schema_version": 1,
		"source":         "control_plane",
		"kind":           kind,
		"event_id":       event.ID,
		"case_name":      caseName,
		"hook":           event.Hook,
		"algorithm":      event.Algorithm,
		"rule_family":    ruleFamily,
		"severity":       event.Severity,
		"message":        sanitizedMessage,
		"attributes":     sanitizedAttrs,
		"exported_at":    time.Now().UTC().Format(time.RFC3339),
	}

	includeToml := true
	if req.IncludeToml != nil {
		includeToml = *req.IncludeToml
	}
	resp := generated.EventCaseExportResponse{
		EventId:        event.ID,
		Kind:           generated.EventCaseExportResponseKind(kind),
		Hook:           event.Hook,
		Algorithm:      event.Algorithm,
		RuleFamily:     ruleFamily,
		CaseName:       caseName,
		SanitizedCase:  sanitizedCase,
		RedactedFields: redactedFields,
	}
	if includeToml {
		preview := buildTomlPreview(kind, ruleFamily, event.Hook, caseName, sanitizedMessage, sanitizedAttrs)
		resp.TomlPreview = &preview
	}
	return resp, nil
}
