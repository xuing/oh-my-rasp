package declarative

import (
	"fmt"
	"regexp"
	"strings"
)

// MaxRegexLen mirrors DeclarativeRule.MAX_REGEX_LEN in the Java agents.
const MaxRegexLen = 512

// IsField reports whether field is a declarative rule predicate field understood by the
// Java agent DeclarativeRuleEngine (arg.*, stack.*, request.uri/method/query/header.*/param.*/correlated).
func IsField(field string) bool {
	f := strings.ToLower(strings.TrimSpace(field))
	switch f {
	case "arg", "argument", "payload",
		"arg.contains", "arg.not_contains", "arg.equals", "arg.starts_with", "arg.ends_with", "arg.matches",
		"stack", "stacktrace", "stack.contains", "stack.prefix", "stack.starts_with",
		"request.uri", "uri", "request.method", "method", "request.query", "query",
		"request.correlated":
		return true
	}
	if strings.HasPrefix(f, "request.header.") && len(f) > len("request.header.") {
		return true
	}
	if strings.HasPrefix(f, "request.param.") && len(f) > len("request.param.") {
		return true
	}
	return false
}

// ValidatePredicate validates operator & value compatibility for a declarative field. A
// failure is a Problem located at the predicate's "field", "op" or "value" member.
func ValidatePredicate(field, operator, value string) error {
	f := strings.ToLower(strings.TrimSpace(field))
	op := strings.ToLower(strings.TrimSpace(operator))
	if !IsField(f) {
		return Problem{Member: "field", Kind: Unsupported, Reason: fmt.Sprintf("%q is not a supported field", field)}
	}
	if strings.TrimSpace(value) == "" {
		return Problem{Member: "value", Kind: Missing, Reason: "is required"}
	}
	switch op {
	case "==", "!=", "equals", "not_equals", "not_contains", "contains", "starts_with", "ends_with", "matches", "prefix":
	default:
		return Problem{Member: "op", Kind: Unsupported, Reason: fmt.Sprintf("%q is not a supported operator", operator)}
	}
	if f == "request.correlated" {
		v := strings.ToLower(strings.TrimSpace(value))
		if v != "true" && v != "false" {
			return Problem{Member: "value", Kind: Unsupported, Reason: "must be true or false for request.correlated"}
		}
		if op != "==" && op != "!=" && op != "equals" && op != "not_equals" {
			return Problem{Member: "op", Kind: NotAllowed, Reason: fmt.Sprintf("%q is not allowed for request.correlated", operator)}
		}
		return nil
	}
	if f == "stack" || f == "stacktrace" {
		if op != "contains" && op != "prefix" && op != "starts_with" {
			return Problem{Member: "op", Kind: NotAllowed, Reason: fmt.Sprintf("%q is not allowed for stack", operator)}
		}
	}
	if op == "matches" || f == "arg.matches" {
		if len(value) > MaxRegexLen {
			return Problem{Member: "value", Kind: TooLong, Reason: fmt.Sprintf("must be a regular expression of at most %d bytes", MaxRegexLen)}
		}
		if _, err := regexp.Compile(value); err != nil {
			return Problem{Member: "value", Kind: Unsupported, Reason: "is not a valid regular expression"}
		}
	}
	return nil
}

// NormalizeFieldOp maps dotted shorthand fields like arg.contains == "x" or stack.prefix == "com."
// into their canonical (field, operator) pair.
func NormalizeFieldOp(field, operator string) (string, string) {
	f := strings.ToLower(strings.TrimSpace(field))
	op := strings.ToLower(strings.TrimSpace(operator))
	if strings.HasPrefix(f, "arg.") {
		suffix := strings.TrimPrefix(f, "arg.")
		switch suffix {
		case "contains", "not_contains", "equals", "starts_with", "ends_with", "matches":
			return "arg", suffix
		}
	}
	if strings.HasPrefix(f, "stack.") {
		suffix := strings.TrimPrefix(f, "stack.")
		switch suffix {
		case "contains", "prefix", "starts_with":
			return "stack", suffix
		}
	}
	return f, op
}

// MatchAttributes evaluates a declarative predicate against event attributes (for Control Plane
// policy simulation and rule testing).
func MatchAttributes(field, operator, value string, regex *regexp.Regexp, message string, attrs map[string]any) bool {
	f, op := NormalizeFieldOp(field, operator)
	if op == "matches" && regex == nil {
		compiled, err := regexp.Compile(value)
		if err != nil {
			return false
		}
		regex = compiled
	}
	candidates := extractValues(f, message, attrs)
	if len(candidates) == 0 {
		if f == "request.correlated" && strings.EqualFold(value, "false") && op != "!=" {
			return true
		}
		return false
	}
	switch op {
	case "==", "equals":
		return anyMatch(candidates, func(c string) bool { return strings.EqualFold(c, value) })
	case "!=", "not_equals":
		return !anyMatch(candidates, func(c string) bool { return strings.EqualFold(c, value) })
	case "starts_with", "prefix":
		needle := strings.ToLower(value)
		return anyMatch(candidates, func(c string) bool { return strings.HasPrefix(strings.ToLower(c), needle) })
	case "ends_with":
		needle := strings.ToLower(value)
		return anyMatch(candidates, func(c string) bool { return strings.HasSuffix(strings.ToLower(c), needle) })
	case "not_contains":
		needle := strings.ToLower(value)
		return !anyMatch(candidates, func(c string) bool { return strings.Contains(strings.ToLower(c), needle) })
	case "matches":
		return regex != nil && anyMatch(candidates, func(c string) bool { return regex.MatchString(c) })
	default:
		needle := strings.ToLower(value)
		return anyMatch(candidates, func(c string) bool { return strings.Contains(strings.ToLower(c), needle) })
	}
}

func extractValues(field, message string, attrs map[string]any) []string {
	var out []string
	addAttr := func(keys ...string) {
		for _, k := range keys {
			if attrs == nil {
				continue
			}
			if raw, ok := attrs[k]; ok && raw != nil {
				switch v := raw.(type) {
				case []string:
					out = append(out, v...)
				case []any:
					for _, item := range v {
						out = append(out, fmt.Sprint(item))
					}
				default:
					out = append(out, fmt.Sprint(v))
				}
			}
		}
	}
	switch {
	case field == "arg" || field == "argument" || field == "payload":
		addAttr("arg", "payload", "command", "query", "path", "url", "expression", "class", "input_value")
		if len(out) == 0 && message != "" {
			out = append(out, message)
		}
	case field == "stack" || field == "stacktrace":
		addAttr("stack", "stack_trace", "stacktrace", "frames")
	case field == "request.uri" || field == "uri":
		addAttr("request.uri", "uri", "request_uri", "path")
	case field == "request.method" || field == "method":
		addAttr("request.method", "method", "request_method")
	case field == "request.query" || field == "query":
		addAttr("request.query", "query", "request_query")
	case field == "request.correlated":
		addAttr("request.correlated", "requestControlled", "request_correlated")
	case strings.HasPrefix(field, "request.header."):
		name := strings.TrimPrefix(field, "request.header.")
		addAttr(field, "header."+name, name)
	case strings.HasPrefix(field, "request.param."):
		name := strings.TrimPrefix(field, "request.param.")
		addAttr(field, "param."+name, name)
	}
	return out
}

// Unquote trims surrounding quotes and whitespace from a rule expression literal.
func Unquote(value string) string {
	return strings.Trim(strings.TrimSpace(value), `"'`)
}

// IsEventField reports whether field is a standard event-level or declarative rule field.
func IsEventField(field string) bool {
	if IsField(field) || strings.HasPrefix(field, "attributes.") || strings.HasPrefix(field, "event.attributes.") {
		return true
	}
	switch field {
	case "any", "message", "event.message", "hook", "event.hook", "algorithm", "event.algorithm", "severity", "event.severity":
		return true
	}
	return false
}

// DefaultHookSeverity returns the baseline severity assigned to default policy rules for a hook.
func DefaultHookSeverity(hook string) string {
	switch hook {
	case "base64", "jndi", "sql", "command", "deserialization", "webshell", "xxe":
		return "critical"
	case "ssrf", "fileupload", "include", "writefile", "loadlibrary", "eval", "ognl":
		return "high"
	case "request", "response", "readfile", "directory", "dns", "rename", "link", "deletefile":
		return "medium"
	default:
		return "high"
	}
}

func anyMatch(values []string, fn func(string) bool) bool {
	for _, v := range values {
		if fn(v) {
			return true
		}
	}
	return false
}
