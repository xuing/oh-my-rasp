package httpapi

import (
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/declarative"
	"github.com/ohmyrasp/control-plane/internal/generated"
)

// A case export turns an event into a regression case that
// scripts/import_feedback.py files into the corpus. The case is constructed,
// not sanitized: every member comes from a constructor that admits one kind
// of source, and nothing else of the event reaches the response.
//
//   - Catalog members: the severity, and the rule family, the catalog's name
//     for the algorithm.
//   - Identifiers: the event id, and the hook and algorithm when they have the
//     shape the importer requires of a rule id.
//   - The operator's own text: the kind and the case name.
//   - Detector inputs, the values the operator discloses by exporting: a case
//     reproduces its decision only with them as observed, so they are kept
//     unchanged under keys caseInputKey admits, and listed for review.
//
// The message is written from the kind, hook and rule family. A key the event
// chose never appears: what the case leaves out is named by the case's own
// members (/hook, /algorithm, /attributes), not by the event's keys. Nothing
// is scrubbed, since no rewriting of free text finds every credential and a
// rewritten input no longer reproduces its decision.

var (
	// caseNamePattern is the importer's slug alphabet in the form its
	// normalization leaves as it is.
	caseNamePattern  = regexp.MustCompile(`^[a-z0-9_](?:[a-z0-9_-]{0,78}[a-z0-9_])?$`)
	slugBreakPattern = regexp.MustCompile(`[^a-z0-9_-]+`)
	// caseIdentifierPattern is the importer's shape of a custom rule id, which
	// a hook, an algorithm or a detail's name must have to be kept.
	caseIdentifierPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)
	tomlBareKeyPattern    = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
)

// eventCase is a case as the export constructs it; document is the only way
// it becomes text.
type eventCase struct {
	kind, name, eventID         string
	hook, algorithm, ruleFamily string
	severity                    string
	inputs                      map[string]any
	// verbatim are JSON Pointers to the detector inputs, omitted to the case
	// members whose event value the case leaves out.
	verbatim, omitted []string
}

func newEventCase(event control.SecurityEvent, req generated.EventCaseExportRequest) (eventCase, error) {
	c := eventCase{kind: string(req.Kind), eventID: event.ID, severity: control.NormalizeEventSeverity(event.Severity)}
	if c.kind != "benign" && c.kind != "attack" {
		return eventCase{}, control.InvalidField("/kind", control.FieldInvalidFormat, "must be benign or attack")
	}
	c.name = importerSlug("feedback-" + c.kind + "-" + event.ID)
	if req.CaseName != nil {
		if !caseNamePattern.MatchString(*req.CaseName) {
			return eventCase{}, control.InvalidField("/case_name", control.FieldInvalidFormat,
				"must be 1 to 80 lowercase letters, digits, hyphens and underscores, neither starting nor ending with a hyphen")
		}
		c.name = *req.CaseName
	}
	var keptHook, keptAlgorithm bool
	c.hook, keptHook = caseIdentifier(event.Hook)
	c.algorithm, keptAlgorithm = caseIdentifier(event.Algorithm)
	if !keptHook {
		c.omitted = append(c.omitted, "/hook")
	}
	if !keptAlgorithm {
		c.omitted = append(c.omitted, "/algorithm")
	}
	c.ruleFamily = control.CanonicalAlgorithm(c.algorithm)
	c.verbatim = []string{}
	var leftOut bool
	c.inputs, leftOut = caseInputs(reportedAttributes(event), "", "/attributes", &c.verbatim)
	if leftOut {
		c.omitted = append(c.omitted, "/attributes")
	}
	slices.Sort(c.verbatim)
	slices.Sort(c.omitted)
	if c.omitted == nil {
		c.omitted = []string{}
	}
	return c, nil
}

func (c eventCase) document() map[string]any {
	return map[string]any{
		"schema_version": 1,
		"source":         "control_plane",
		"kind":           c.kind,
		"event_id":       c.eventID,
		"case_name":      c.name,
		"hook":           c.hook,
		"algorithm":      c.algorithm,
		"rule_family":    c.ruleFamily,
		"severity":       c.severity,
		"message":        caseMessage(c.kind, c.hook, c.ruleFamily),
		"attributes":     c.inputs,
		"exported_at":    time.Now().UTC().Format(time.RFC3339),
	}
}

func buildEventCaseExport(event control.SecurityEvent, req generated.EventCaseExportRequest) (generated.EventCaseExportResponse, error) {
	c, err := newEventCase(event, req)
	if err != nil {
		return generated.EventCaseExportResponse{}, err
	}
	document := c.document()
	response := generated.EventCaseExportResponse{
		EventId:          c.eventID,
		Kind:             generated.EventCaseExportResponseKind(c.kind),
		Hook:             c.hook,
		Algorithm:        c.algorithm,
		RuleFamily:       c.ruleFamily,
		CaseName:         c.name,
		SanitizedCase:    document,
		RedactedFields:   c.omitted,
		VerbatimFields:   c.verbatim,
		VerbatimFindings: []generated.EventCaseFinding{},
	}
	if req.IncludeToml == nil || *req.IncludeToml {
		preview := buildTomlPreview(document)
		response.TomlPreview = &preview
	}
	// The importer scans every string of the record it is given, the case
	// alone or this whole response; the other members repeat the case's or
	// are pointers built from admitted keys.
	importerFindings(document, "/sanitized_case", &response.VerbatimFindings)
	if response.TomlPreview != nil {
		importerFindings(*response.TomlPreview, "/toml_preview", &response.VerbatimFindings)
	}
	return response, nil
}

// importerSlug is the importer's normalization of a case name.
func importerSlug(name string) string {
	slug := strings.Trim(slugBreakPattern.ReplaceAllString(strings.ToLower(name), "-"), "-")
	if len(slug) > 80 {
		slug = strings.TrimRight(slug[:80], "-")
	}
	if slug == "" {
		return "feedback-case"
	}
	return slug
}

func caseIdentifier(value string) (string, bool) {
	if value == "" || caseIdentifierPattern.MatchString(value) {
		return value, true
	}
	return "", false
}

func caseMessage(kind, hook, ruleFamily string) string {
	message := kind + " case"
	if ruleFamily != "" {
		message += " for rule " + ruleFamily
	}
	if hook != "" {
		message += " on hook " + hook
	}
	return message
}

// caseInputKey admits the dotted path of a detector input: a field the rule
// catalog reads, whose path is the catalog's own text, or a detail the hook's
// detector reported under a name with the shape of an identifier.
func caseInputKey(path string) bool {
	if name, ok := strings.CutPrefix(path, declarative.DetailPrefix); ok {
		return caseIdentifierPattern.MatchString(name)
	}
	return declarative.IsInputAttribute(path)
}

// caseInputs keeps the members whose dotted path caseInputKey admits, as they
// are, and reports whether it left any out. A member of an object has its
// parent's path, a dot and its key, so an attribute reads the same nested or
// flattened. It appends the JSON Pointer of each input it keeps.
func caseInputs(members map[string]any, path string, pointer string, verbatim *[]string) (kept map[string]any, leftOut bool) {
	kept = map[string]any{}
	for _, key := range slices.Sorted(maps.Keys(members)) {
		memberPath, memberPointer := path+key, pointer+"/"+pointerToken(key)
		if caseInputKey(memberPath) {
			kept[key] = members[key]
			*verbatim = append(*verbatim, memberPointer)
			continue
		}
		if object, ok := members[key].(map[string]any); ok {
			inputs, left := caseInputs(object, memberPath+".", memberPointer, verbatim)
			if len(inputs) > 0 {
				kept[key] = inputs
				leftOut = leftOut || left
				continue
			}
		}
		leftOut = true
	}
	return kept, leftOut
}

// pointerToken escapes a key as a JSON Pointer reference token (RFC 6901).
func pointerToken(key string) string {
	return strings.ReplaceAll(strings.ReplaceAll(key, "~", "~0"), "/", "~1")
}

// pythonSpace is what Python's \s matches in a str pattern (str.isspace),
// which is more than Go's \s.
const pythonSpace = `\t-\r\x1c-\x20\x{85}\p{Z}`

// importerSecretPatterns are scripts/import_feedback.py's SECRET_PATTERNS
// with its names, ported once so the API reports what the importer would
// refuse. The ports match wherever the originals do: Go's \b finds a boundary
// wherever Python's does, \s is spelled out as Python's, the negative
// lookaheads are dropped because the character that follows them can never
// start <REDACTED>, and pythonFold maps the two letters Python's IGNORECASE
// also reads as i and Go's does not.
var importerSecretPatterns = []struct {
	name    generated.EventCaseFindingPattern
	pattern *regexp.Regexp
}{
	{generated.PemPrivateKey, regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`)},
	{generated.JwtToken, regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`)},
	{generated.AwsAccessKey, regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)},
	{generated.BearerOrBasicCredential, regexp.MustCompile(`(?i)\b(?:bearer|basic)[` + pythonSpace + `]+[A-Za-z0-9._~+/=-]{6,}`)},
	{generated.UrlUserinfo, regexp.MustCompile(`[a-zA-Z][a-zA-Z0-9+.-]*://[^/@:` + pythonSpace + `]+:[^/@` + pythonSpace + `]+@`)},
	{generated.RawCookieAssignment, regexp.MustCompile(`(?i)\bJSESSIONID=[A-Za-z0-9._-]{6,}`)},
	{generated.RawPasswordLiteral, regexp.MustCompile(`(?i)\b(?:password|passwd|api_key|secret_key)[` + pythonSpace + `]*[:=][` + pythonSpace + `]*['"]?[A-Za-z0-9!@#$%^&*_.-]{6,}`)},
}

var pythonFold = strings.NewReplacer("\u0130", "i", "\u0131", "i")

// importerFindings reports each string in value, at pointer, that one of the
// importer's patterns matches, the way the importer scans a case.
func importerFindings(value any, pointer string, findings *[]generated.EventCaseFinding) {
	switch typed := value.(type) {
	case string:
		text := pythonFold.Replace(typed)
		for _, secret := range importerSecretPatterns {
			if secret.pattern.MatchString(text) {
				*findings = append(*findings, generated.EventCaseFinding{Path: pointer, Pattern: secret.name})
			}
		}
	case map[string]any:
		for _, key := range slices.Sorted(maps.Keys(typed)) {
			importerFindings(typed[key], pointer+"/"+pointerToken(key), findings)
		}
	case []any:
		for i, item := range typed {
			importerFindings(item, pointer+"/"+strconv.Itoa(i), findings)
		}
	}
}

// requestMembers are the attributes the [case.request] table shows, read
// through control.EventRequestOf.
var requestMembers = []string{"request", "request.method", "request.uri", "request.query"}

// buildTomlPreview renders a case as a regression-case entry. It reads only the
// case, so it shows nothing the JSON does not.
func buildTomlPreview(sanitizedCase map[string]any) string {
	field := func(name string) string { text, _ := sanitizedCase[name].(string); return text }
	attributes, _ := sanitizedCase["attributes"].(map[string]any)
	var b strings.Builder
	b.WriteString("# Exported feedback regression case. Its detector inputs are as observed: review them before sharing.\n")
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
	writeTomlPair(&b, "note", field("message"))

	if request := control.EventRequestOf(attributes); request != (control.EventRequest{}) {
		b.WriteString("\n[case.request]\n")
		for _, pair := range [][2]string{{"method", request.Method}, {"uri", request.URI}, {"query", request.Query}} {
			if pair[1] != "" {
				writeTomlPair(&b, pair[0], pair[1])
			}
		}
	}

	// A detail keeps its name without the prefix; another input keeps its key
	// unless a detail of that name was reported.
	detail := map[string]any{}
	for key, value := range attributes {
		if name, ok := strings.CutPrefix(key, declarative.DetailPrefix); ok {
			detail[name] = value
		}
	}
	for key, value := range attributes {
		if _, taken := detail[key]; !taken && !strings.HasPrefix(key, declarative.DetailPrefix) && !slices.Contains(requestMembers, key) {
			detail[key] = value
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
