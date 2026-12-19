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

// secretNames are the names, as they appear in text, of values that grant
// access. A name matches with anything around it ("access_token", "x-api-key").
const secretNames = `password|passwd|secret|token|api[-_]?key|apikey|jsessionid|session[-_]?id|signature|credential`

var (
	exportPemPattern             = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)`)
	exportBearerPattern          = regexp.MustCompile(`(?i)\b((?:bearer|basic)\s+)[A-Za-z0-9._~+/=-]+`)
	exportUrlCredPattern         = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)[^/\s@:]+:[^/\s@]*@`)
	exportQueryAssignmentPattern = regexp.MustCompile(`(?i)([?&][a-z0-9_-]*(?:` + secretNames + `)[a-z0-9_-]*["']?\s*[:=]\s*)(?:"(?:\\.|[^"\\])*(?:"|$)|'(?:\\.|[^'\\])*(?:'|$)|[^\s&;,"'<>}\]]+)`)
	exportAssignmentPattern      = regexp.MustCompile(`(?i)\b([a-z0-9_-]*(?:` + secretNames + `)[a-z0-9_-]*["']?\s*[:=]\s*)(?:"(?:\\.|[^"\\])*(?:"|$)|'(?:\\.|[^'\\])*(?:'|$)|[^\s;,"'<>}\]]+)`)
	exportJwtPattern             = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]*\.eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]+`)
	exportAwsKeyPattern          = regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)
	exportEmailPattern           = regexp.MustCompile(`\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b`)
	exportQuerySegmentPattern    = regexp.MustCompile(`\?[^\s"'<>#]+`)
	exportForwardedNodePattern   = regexp.MustCompile(`(?i)\b(?:for|by)=(?:"[^"]*"|[^;,\s]*)`)
	exportCaseSlugPattern        = regexp.MustCompile(`[^a-z0-9_-]+`)
	tomlBareKeyPattern           = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	exportDottedQuadPattern      = regexp.MustCompile(`^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$`)
)

// exportName is a header, parameter or attribute name in the one form every
// comparison uses: lowercase letters and digits, so "api-key", "API_KEY" and
// "apiKey" are the same name.
func exportName(name string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(name) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// isSensitiveExportKey reports a name that holds a credential, by what it
// contains in exportName form.
func isSensitiveExportKey(key string) bool {
	name := exportName(key)
	for _, token := range []string{
		"authorization", "cookie", "apikey", "password", "passwd", "secret", "token",
		"privatekey", "credential", "session", "auth", "signature", "csrf", "xsrf",
	} {
		if strings.Contains(name, token) {
			return true
		}
	}
	return false
}

// isSensitiveQueryParameter adds the short names credentials travel under in
// URLs (an OAuth code, a signed URL's sig, a Google-style key) to the
// sensitive key names.
func isSensitiveQueryParameter(name string) bool {
	return isSensitiveExportKey(name) || slices.Contains([]string{"sig", "sid", "code", "key"}, exportName(name))
}

// exportSafeHeaders are the only headers a case keeps, in exportName form.
// Their values are still scrubbed; every other header is redacted, as is any
// header block that is not a structured object.
var exportSafeHeaders = []string{
	"accept", "acceptencoding", "acceptlanguage", "cachecontrol", "connection", "contentlength",
	"contenttype", "dnt", "forwarded", "host", "origin", "referer", "te", "upgrade", "useragent", "via",
	"xforwardedfor", "xforwardedhost", "xforwardedport", "xforwardedproto", "xrealip", "xrequestedwith",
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

// isIPKey reports a name that says its value is an address: client_ip,
// remoteAddr, X-Forwarded-For.
func isIPKey(key string) bool {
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
	return strings.HasSuffix(joined, "forwardedfor") || joined == "forwarded" || strings.HasSuffix(joined, "realip")
}

// isRawRepresentation reports a value that carries a request's headers or
// body as one piece of text or an unparsed structure: nothing in it can be
// told apart from a credential, so it is never kept.
func isRawRepresentation(key string, value any) bool {
	words := keyWords(key)
	if len(words) == 0 {
		return false
	}
	if slices.Contains(words, "body") {
		return true
	}
	if last := words[len(words)-1]; last == "headers" || last == "header" {
		_, structured := value.(map[string]any)
		return !structured
	}
	return false
}

// headerName is the header an attribute holds, when it holds one: the member
// of a headers object (key is the header) or a dotted key under "headers"
// ("request.headers.Referer"). ok is false for any other attribute.
func headerName(key string, inHeaders bool) (name string, ok bool) {
	words := keyWords(key)
	for i, word := range words {
		if (word == "headers" || word == "header") && i+1 < len(words) {
			return strings.Join(words[i+1:], ""), true
		}
	}
	if inHeaders {
		return exportName(key), true
	}
	return "", false
}

// namesHeaders reports a key whose map value is a set of headers.
func namesHeaders(key string) bool {
	words := keyWords(key)
	return len(words) > 0 && (words[len(words)-1] == "headers" || words[len(words)-1] == "header")
}

func unescape(component string) string {
	if decoded, err := url.QueryUnescape(component); err == nil {
		return decoded
	}
	return component
}

// caseSanitizer redacts an event for export and records the path of every
// value it changed. Every IP address it meets becomes a placeholder naming
// its category, with public addresses numbered in the order they are first
// met, so one address is one placeholder throughout the export.
type caseSanitizer struct {
	redacted  map[string]struct{}
	addresses map[netip.Addr]string
	public    int
}

func newCaseSanitizer() *caseSanitizer {
	return &caseSanitizer{redacted: map[string]struct{}{}, addresses: map[netip.Addr]string{}}
}

func (c *caseSanitizer) mark(path string) { c.redacted[path] = struct{}{} }

// text scrubs secrets and addresses that can appear inside any string.
func (c *caseSanitizer) text(value string, path string) string {
	scrubbed, changed := c.scrub(value)
	if changed {
		c.mark(path)
	}
	return scrubbed
}

func (c *caseSanitizer) scrub(value string) (string, bool) {
	// Query strings first: their parameters are judged by name, and what
	// they leave is not an assignment the patterns below could mistake.
	out := exportQuerySegmentPattern.ReplaceAllStringFunc(value, func(segment string) string {
		return "?" + c.query(segment[1:])
	})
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
		out = rule.pattern.ReplaceAllString(out, rule.replacement)
	}
	out = c.replaceAddresses(out)
	return out, out != value
}

// query redacts the values of sensitive parameters in a query string and
// keeps everything else byte for byte. A parameter named for an address keeps
// its value only as address placeholders.
func (c *caseSanitizer) query(query string) string {
	parameters := strings.Split(query, "&")
	for i, parameter := range parameters {
		name, value, hasValue := strings.Cut(parameter, "=")
		if !hasValue {
			continue
		}
		switch decoded := unescape(name); {
		case isSensitiveQueryParameter(decoded):
			parameters[i] = name + "=" + redactedMarker
		case isIPKey(decoded):
			parameters[i] = name + "=" + c.addressValue(unescape(value))
		}
	}
	return strings.Join(parameters, "&")
}

// addressValue is the value of an attribute named for an address, with its
// addresses replaced; a value that holds none is a host name or an opaque
// identifier and is redacted whole.
func (c *caseSanitizer) addressValue(value string) string {
	replaced := c.replaceAddresses(value)
	if replaced == value {
		return redactedMarker
	}
	return replaced
}

// replaceAddresses replaces every IP address in text, however it is written:
// bare, with a port, in brackets, in a URL host or a Forwarded header, as
// IPv4-mapped IPv6, or as dotted quads with leading zeros.
func (c *caseSanitizer) replaceAddresses(text string) string {
	isAddressByte := func(b byte) bool {
		return b == ':' || b == '.' || '0' <= b && b <= '9' || 'a' <= b && b <= 'f' || 'A' <= b && b <= 'F'
	}
	var out strings.Builder
	for i := 0; i < len(text); {
		if !isAddressByte(text[i]) {
			out.WriteByte(text[i])
			i++
			continue
		}
		j := i
		for j < len(text) && isAddressByte(text[j]) {
			j++
		}
		out.WriteString(c.addressRun(text[i:j]))
		i = j
	}
	return out.String()
}

// addressRun replaces the address in a run of address characters, if the run
// is one, keeping a port and sentence punctuation after it.
func (c *caseSanitizer) addressRun(run string) string {
	if addr, ok := parseExportAddr(run); ok {
		return c.placeholder(addr)
	}
	core := strings.TrimRight(run, ".:")
	if addr, ok := parseExportAddr(core); ok {
		return c.placeholder(addr) + run[len(core):]
	}
	if host, port, found := strings.Cut(core, ":"); found && port != "" && strings.Trim(port, "0123456789") == "" {
		if addr, ok := parseExportAddr(host); ok && addr.Is4() {
			return c.placeholder(addr) + core[len(host):] + run[len(core):]
		}
	}
	return run
}

// parseExportAddr reads an IPv4 address with or without leading zeros, which
// some parsers read as octal, or an IPv6 address.
func parseExportAddr(text string) (netip.Addr, bool) {
	if addr, err := netip.ParseAddr(text); err == nil {
		return addr, true
	}
	octets := exportDottedQuadPattern.FindStringSubmatch(text)
	if octets == nil {
		return netip.Addr{}, false
	}
	var quad [4]byte
	for i, octet := range octets[1:] {
		n, _ := strconv.Atoi(octet)
		if n > 255 {
			return netip.Addr{}, false
		}
		quad[i] = byte(n)
	}
	return netip.AddrFrom4(quad), true
}

// placeholder names addr by category. Equal addresses get equal placeholders.
func (c *caseSanitizer) placeholder(addr netip.Addr) string {
	addr = addr.Unmap().WithZone("")
	if known, ok := c.addresses[addr]; ok {
		return known
	}
	var name string
	switch {
	case addr.IsLoopback():
		name = "<loopback>"
	case addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsInterfaceLocalMulticast():
		name = "<link-local>"
	case addr.IsPrivate() && addr.Is4():
		name = "<private>"
	case addr.IsPrivate():
		name = "<unique-local>"
	case addr.IsUnspecified():
		name = "<unspecified>"
	case addr.IsMulticast():
		name = "<multicast>"
	default:
		c.public++
		name = fmt.Sprintf("<public-%d>", c.public)
	}
	c.addresses[addr] = name
	return name
}

// forwarded keeps the nodes of a Forwarded header as address placeholders and
// redacts the ones that are not addresses, which are obfuscated identifiers
// of the proxy chain.
func (c *caseSanitizer) forwarded(value string) string {
	value = c.replaceAddresses(value)
	return exportForwardedNodePattern.ReplaceAllStringFunc(value, func(match string) string {
		if strings.Contains(match, "<") {
			return match
		}
		name, _, _ := strings.Cut(match, "=")
		return name + "=" + redactedMarker
	})
}

// object sanitizes the members of an attribute object at path, in key order
// so the export is the same every time. A key that itself holds a secret is
// scrubbed, and the member is recorded under the scrubbed key.
func (c *caseSanitizer) object(members map[string]any, path string, depth int, inHeaders bool) map[string]any {
	out := make(map[string]any, len(members))
	for _, key := range slices.Sorted(maps.Keys(members)) {
		safeKey, changed := c.scrub(key)
		childPath := path + "." + safeKey
		if changed {
			c.mark(childPath)
		}
		out[safeKey] = c.attribute(key, members[key], childPath, depth+1, inHeaders)
	}
	return out
}

// attribute sanitizes one attribute value at path, whose key is key. Keys are
// judged word by word, so the daemon's dotted keys ("request.query",
// "detail.password") are judged like nested ones. What is kept is what is
// known to be safe: headers on the allowlist, and text with its secrets and
// addresses scrubbed; raw headers and bodies are not kept.
func (c *caseSanitizer) attribute(key string, value any, path string, depth int, inHeaders bool) any {
	if depth > 8 {
		c.mark(path)
		return nil
	}
	if isRawRepresentation(key, value) || isSensitiveExportKey(key) {
		c.mark(path)
		return redactedMarker
	}
	if name, isHeader := headerName(key, inHeaders); isHeader && !slices.Contains(exportSafeHeaders, name) {
		c.mark(path)
		return redactedMarker
	}
	switch typed := value.(type) {
	case string:
		original := typed
		switch words := keyWords(key); {
		case isIPKey(key) && strings.HasSuffix(strings.Join(words, ""), "forwarded"):
			typed = c.forwarded(typed)
		case isIPKey(key):
			typed = c.addressValue(typed)
		case len(words) > 0 && (words[len(words)-1] == "query" || strings.HasSuffix(strings.Join(words, ""), "querystring")):
			typed = c.query(typed)
		}
		if typed != original {
			c.mark(path)
		}
		return c.text(typed, path)
	case map[string]any:
		return c.object(typed, path, depth, namesHeaders(key))
	case []any:
		out := make([]any, len(typed))
		for i, item := range typed {
			out[i] = c.attribute(key, item, fmt.Sprintf("%s[%d]", path, i), depth+1, inHeaders)
		}
		return out
	default:
		if isIPKey(key) {
			c.mark(path)
			return redactedMarker
		}
		return typed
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

func buildEventCaseExport(event control.SecurityEvent, req generated.EventCaseExportRequest) (generated.EventCaseExportResponse, error) {
	kind := string(req.Kind)
	if kind != "benign" && kind != "attack" {
		return generated.EventCaseExportResponse{}, control.InvalidField("/kind", control.FieldInvalidFormat, "must be benign or attack")
	}
	sanitizer := newCaseSanitizer()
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
	b.WriteString("# Exported sanitized feedback regression case; review before sharing\n")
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
