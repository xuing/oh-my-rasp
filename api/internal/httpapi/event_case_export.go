package httpapi

import (
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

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
	tomlBareKeyPattern           = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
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

// isSensitiveQueryParameter adds URL signatures to the sensitive key names:
// a signed URL's signature grants access like a token.
func isSensitiveQueryParameter(name string) bool {
	lower := strings.ToLower(name)
	return isSensitiveExportKey(lower) || lower == "sig" || strings.Contains(lower, "signature")
}

// keyWords splits an attribute key into lowercase words at punctuation and
// case changes: "request.X-Forwarded-For" is request x forwarded for,
// "remoteAddr" is remote addr and "clientIPAddress" is client ip address.
func keyWords(key string) []string {
	runes := []rune(key)
	var words []string
	start := -1
	for i, r := range runes {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			if start >= 0 {
				words = append(words, strings.ToLower(string(runes[start:i])))
				start = -1
			}
			continue
		}
		if start >= 0 && unicode.IsUpper(r) && (!unicode.IsUpper(runes[i-1]) || i+1 < len(runes) && unicode.IsLower(runes[i+1])) {
			words = append(words, strings.ToLower(string(runes[start:i])))
			start = i
		}
		if start < 0 {
			start = i
		}
	}
	if start >= 0 {
		words = append(words, strings.ToLower(string(runes[start:])))
	}
	return words
}

// isIPAttribute reports an attribute that holds an IP address: its key names
// one (client_ip, remoteAddr, X-Forwarded-For) or, outside the detection
// payload, its whole value is one or a list of them, with or without a port.
// A payload keeps its addresses: an SSRF case needs the address it targeted.
func isIPAttribute(key string, value any, payload bool) bool {
	words := keyWords(key)
	joined := strings.Join(words, "")
	for i, word := range words {
		if word == "ip" {
			return true
		}
		if i > 0 && (word == "addr" || word == "address") && slices.Contains([]string{"remote", "client", "peer", "source"}, words[i-1]) {
			return true
		}
	}
	if strings.HasSuffix(joined, "forwardedfor") || joined == "forwarded" || strings.HasSuffix(joined, "realip") {
		return true
	}
	text, ok := value.(string)
	if payload || !ok || strings.TrimSpace(text) == "" {
		return false
	}
	for _, part := range strings.Split(text, ",") {
		part = strings.TrimSpace(part)
		if _, err := netip.ParseAddr(part); err == nil {
			continue
		}
		if _, err := netip.ParseAddrPort(part); err == nil {
			continue
		}
		return false
	}
	return true
}

// redactQuery replaces the values of sensitive and address parameters in a
// query string and keeps everything else byte for byte.
func redactQuery(query string, payload bool) (string, bool) {
	parameters := strings.Split(query, "&")
	changed := false
	for i, parameter := range parameters {
		name, value, hasValue := strings.Cut(parameter, "=")
		if hasValue && (isSensitiveQueryParameter(unescape(name)) || isIPAttribute(unescape(name), unescape(value), payload)) {
			parameters[i] = name + "=" + redactedMarker
			changed = true
		}
	}
	return strings.Join(parameters, "&"), changed
}

func unescape(component string) string {
	if decoded, err := url.QueryUnescape(component); err == nil {
		return decoded
	}
	return component
}

// caseSanitizer redacts an event for export and records the path of every
// value it changed.
type caseSanitizer struct {
	redacted map[string]struct{}
}

func (c *caseSanitizer) mark(path string) { c.redacted[path] = struct{}{} }

// text scrubs secrets that can appear inside any string.
func (c *caseSanitizer) text(value string, path string) string {
	scrubbed, changed := scrub(value)
	if changed {
		c.mark(path)
	}
	return scrubbed
}

func scrub(value string) (string, bool) {
	out, changed := value, false
	for _, rule := range []struct {
		pattern     *regexp.Regexp
		replacement string
	}{
		{exportPemPattern, redactedMarker},
		{exportBearerPattern, "${1}" + redactedMarker},
		{exportUrlCredPattern, "${1}" + redactedMarker + "@"},
		{exportQueryAssignmentPattern, "${1}" + redactedMarker},
		{exportAssignmentPattern, "${1}" + redactedMarker},
		{exportJwtPattern, redactedMarker},
		{exportAwsKeyPattern, redactedMarker},
		{exportEmailPattern, redactedMarker},
	} {
		if rule.pattern.MatchString(out) {
			out = rule.pattern.ReplaceAllString(out, rule.replacement)
			changed = true
		}
	}
	return out, changed
}

// object sanitizes the members of an attribute object at path. A key that
// itself holds a secret is scrubbed, and the member is recorded under the
// scrubbed key. At the top, the detail.* members and the legacy payload keys
// are the detection payload.
func (c *caseSanitizer) object(members map[string]any, path string, depth int, payload bool) map[string]any {
	out := make(map[string]any, len(members))
	for key, value := range members {
		safeKey, changed := scrub(key)
		childPath := path + "." + safeKey
		if changed {
			c.mark(childPath)
		}
		inPayload := payload || depth == 0 && (key == "detail" || strings.HasPrefix(key, "detail.") || slices.Contains(legacyCaseDetailKeys, key))
		out[safeKey] = c.attribute(key, value, childPath, depth+1, inPayload)
	}
	return out
}

// attribute sanitizes one attribute value at path, whose key is key. Keys are
// judged word by word, so the daemon's dotted keys ("request.query",
// "detail.password") are judged like nested ones.
func (c *caseSanitizer) attribute(key string, value any, path string, depth int, payload bool) any {
	if depth > 8 {
		c.mark(path)
		return nil
	}
	if isSensitiveExportKey(key) || isIPAttribute(key, value, payload) {
		c.mark(path)
		return redactedMarker
	}
	switch typed := value.(type) {
	case string:
		if redacted, changed := redactQueryIn(key, typed, payload); changed {
			typed = redacted
			c.mark(path)
		}
		return c.text(typed, path)
	case map[string]any:
		return c.object(typed, path, depth, payload)
	case []any:
		out := make([]any, len(typed))
		for i, item := range typed {
			out[i] = c.attribute(key, item, fmt.Sprintf("%s[%d]", path, i), depth+1, payload)
		}
		return out
	default:
		return typed
	}
}

// redactQueryIn redacts sensitive query parameters in an attribute that holds
// a query string (request.query) or a URI with one (request.uri).
func redactQueryIn(key string, value string, payload bool) (string, bool) {
	words := keyWords(key)
	if len(words) == 0 {
		return value, false
	}
	switch last := words[len(words)-1]; {
	case last == "query" || strings.HasSuffix(strings.Join(words, ""), "querystring"):
		return redactQuery(value, payload)
	case last == "uri" || last == "url" || last == "href":
		if target, query, found := strings.Cut(value, "?"); found {
			if redacted, changed := redactQuery(query, payload); changed {
				return target + "?" + redacted, true
			}
		}
	}
	return value, false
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

func buildEventCaseExport(event control.SecurityEvent, req generated.EventCaseExportRequest) (generated.EventCaseExportResponse, error) {
	kind := string(req.Kind)
	if kind != "benign" && kind != "attack" {
		return generated.EventCaseExportResponse{}, control.InvalidField("/kind", control.FieldInvalidFormat, "must be benign or attack")
	}
	sanitizer := caseSanitizer{redacted: map[string]struct{}{}}
	attributes := sanitizer.object(event.Attributes, "attributes", 0, false)
	hook := sanitizer.text(event.Hook, "hook")
	algorithm := sanitizer.text(event.Algorithm, "algorithm")
	caseName := sanitizeCaseName(sanitizer.text(stringFromPointer(req.CaseName), "case_name"), event.ID, kind)
	ruleFamily := canonicalRuleFamily(algorithm)
	sanitizedCase := map[string]any{
		"schema_version": 1,
		"source":         "control_plane",
		"kind":           kind,
		"event_id":       event.ID,
		"case_name":      caseName,
		"hook":           hook,
		"algorithm":      algorithm,
		"rule_family":    ruleFamily,
		"severity":       sanitizer.text(event.Severity, "severity"),
		"message":        sanitizer.text(event.Message, "message"),
		"attributes":     attributes,
		"exported_at":    time.Now().UTC().Format(time.RFC3339),
	}
	redactedFields := make([]string, 0, len(sanitizer.redacted))
	for path := range sanitizer.redacted {
		redactedFields = append(redactedFields, path)
	}
	slices.Sort(redactedFields)
	response := generated.EventCaseExportResponse{
		EventId:        event.ID,
		Kind:           generated.EventCaseExportResponseKind(kind),
		Hook:           hook,
		Algorithm:      algorithm,
		RuleFamily:     ruleFamily,
		CaseName:       caseName,
		SanitizedCase:  sanitizedCase,
		RedactedFields: redactedFields,
	}
	if req.IncludeToml == nil || *req.IncludeToml {
		preview := buildTomlPreview(sanitizedCase)
		response.TomlPreview = &preview
	}
	return response, nil
}

// legacyCaseDetailKeys are top-level attributes other producers send for
// what the daemon reports as detail.<key>.
var legacyCaseDetailKeys = []string{"payload", "command", "path", "url", "expression"}

// buildTomlPreview renders a sanitized case as a regression-case entry. It
// reads only the sanitized case, so it can show nothing the JSON does not.
func buildTomlPreview(sanitizedCase map[string]any) string {
	field := func(name string) string { text, _ := sanitizedCase[name].(string); return text }
	attributes, _ := sanitizedCase["attributes"].(map[string]any)
	var b strings.Builder
	b.WriteString("# Exported sanitized feedback regression case (verified secret-free)\n")
	b.WriteString("[[case]]\n")
	writeTomlPair(&b, "name", field("case_name"))
	writeTomlPair(&b, "kind", field("kind"))
	if hook := field("hook"); hook != "" {
		writeTomlPair(&b, "hook", hook)
	}
	if family := field("rule_family"); family != "" {
		writeTomlPair(&b, "rule_family", family)
	}
	if field("kind") == "benign" {
		writeTomlPair(&b, "expect", "allow")
	} else {
		writeTomlPair(&b, "expect", "match")
	}
	if note := field("message"); note != "" {
		writeTomlPair(&b, "note", note)
	}

	request := control.EventRequestOf(attributes)
	if request == (control.EventRequest{}) {
		flat := func(keys ...string) string {
			for _, key := range keys {
				if text, ok := attributes[key].(string); ok && strings.TrimSpace(text) != "" {
					return text
				}
			}
			return ""
		}
		request = control.EventRequest{Method: flat("method"), URI: flat("uri", "request_uri"), Query: flat("query")}
	}
	if request != (control.EventRequest{}) {
		b.WriteString("\n[case.request]\n")
		for _, pair := range [][2]string{{"method", request.Method}, {"uri", request.URI}, {"query", request.Query}} {
			if pair[1] != "" {
				writeTomlPair(&b, pair[0], pair[1])
			}
		}
	}

	detail := map[string]any{}
	for key, value := range attributes {
		if name, ok := strings.CutPrefix(key, "detail."); ok && name != "" {
			detail[name] = value
		}
	}
	for _, key := range legacyCaseDetailKeys {
		if value, ok := attributes[key]; ok {
			if _, taken := detail[key]; !taken {
				detail[key] = value
			}
		}
	}
	if len(detail) > 0 {
		b.WriteString("\n[case.detail]\n")
		for _, key := range slices.Sorted(maps.Keys(detail)) {
			writeTomlPair(&b, key, detail[key])
		}
	}
	return b.String()
}

func writeTomlPair(b *strings.Builder, key string, value any) {
	if !tomlBareKeyPattern.MatchString(key) {
		key = tomlString(key)
	}
	b.WriteString(key + " = " + tomlValue(value) + "\n")
}

// tomlValue renders scalars as TOML values and anything else as its JSON
// text in a string.
func tomlValue(value any) string {
	switch typed := value.(type) {
	case string:
		return tomlString(typed)
	case bool:
		return strconv.FormatBool(typed)
	case float64:
		if typed == math.Trunc(typed) && math.Abs(typed) <= 1<<53 {
			return strconv.FormatInt(int64(typed), 10)
		}
		if !math.IsInf(typed, 0) && !math.IsNaN(typed) {
			return strconv.FormatFloat(typed, 'g', -1, 64)
		}
	case int:
		return strconv.Itoa(typed)
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		return tomlString(fmt.Sprint(value))
	}
	return tomlString(string(encoded))
}

// tomlString quotes text as a TOML basic string.
func tomlString(text string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range strings.ToValidUTF8(text, "\uFFFD") {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\b':
			b.WriteString(`\b`)
		case '\t':
			b.WriteString(`\t`)
		case '\n':
			b.WriteString(`\n`)
		case '\f':
			b.WriteString(`\f`)
		case '\r':
			b.WriteString(`\r`)
		default:
			if r < 0x20 || r == 0x7f {
				fmt.Fprintf(&b, `\u%04X`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}
