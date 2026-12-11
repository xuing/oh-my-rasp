package declarative

import (
	"errors"
	"slices"
	"strings"
)

type Rule struct {
	URISource      string      `json:"uriSource,omitempty"`
	Type           string      `json:"type,omitempty"`
	OutsideRequest *bool       `json:"outside_request,omitempty"`
	When           []Predicate `json:"when,omitempty"`
	ID             string      `json:"id"`
	Name           string      `json:"name"`
	Hook           string      `json:"hook"`
	Algorithm      string      `json:"algorithm"`
	Action         string      `json:"action"`
	Severity       string      `json:"severity"`
	Expression     string      `json:"expression"`
	Tags           []string    `json:"tags"`
	Description    string      `json:"description"`
}

func (r Rule) ValidateURISource() error {
	switch r.URISource {
	case "", "wrapper":
		return nil
	case "container":
		if r.Type == "builtin" {
			return errors.New("selects the view for a declarative rule")
		}
		return nil
	default:
		return errors.New("must be wrapper or container")
	}
}

// BehaviorErrors checks the executable definition of a single rule. The control store
// separately checks that the hook and algorithm exist in the agent catalogue.
func (r Rule) BehaviorErrors() []string {
	var problems []string
	if strings.TrimSpace(r.Expression) == "" && len(r.When) == 0 {
		problems = append(problems, "expression is required")
	} else if _, err := CompileRule(r.Expression, r.Type, r.Action, r.When); err != nil {
		problems = append(problems, "expression "+err.Error())
	}
	if r.Action != "" && !slices.Contains([]string{"log", "block", "ignore"}, r.Action) {
		problems = append(problems, "action must be log, block, or ignore")
	}
	if r.Severity != "" && !slices.Contains([]string{"critical", "high", "medium", "low", "info"}, r.Severity) {
		problems = append(problems, "severity is not supported")
	}
	return problems
}

// The uploader prefixes agent detail keys. The preview form also accepts the plain key.
func receiptString(attrs map[string]any, key string) (string, bool) {
	value, exists := attrs["detail."+key]
	if !exists {
		value = attrs[key]
	}
	text, ok := value.(string)
	return text, ok
}

// PreviewAttributes returns the evidence applicable to one predicate. Attribute aliases for
// file paths, other URI views or unrelated operations must not supply missing route evidence.
func (r Rule) PreviewAttributes(field string, attrs map[string]any, message string) (map[string]any, string, string) {
	source := r.URISource
	if source == "" {
		source = "wrapper"
	}
	field, _ = NormalizeFieldOp(field, "")
	recorded, _ := receiptString(attrs, "uri_source")
	_, nativeRecorded := receiptString(attrs, "container_uri")
	if r.URISource == "" && recorded == "" && !nativeRecorded {
		return attrs, message, ""
	}
	key := "request_uri"
	switch source {
	case "container":
		key = "container_uri"
		if route, ok := receiptString(attrs, key); !ok || route == "" {
			return nil, "", "container URI was not observed"
		}
	case "wrapper":
	default:
		return nil, "", "unknown URI source"
	}
	switch field {
	case "request.uri", "uri":
		route, ok := receiptString(attrs, key)
		if !ok && source == "wrapper" && recorded == "" && !nativeRecorded {
			// An explicit wrapper preview may use a named request URI in a legacy receipt.
			route, ok = attrs["request.uri"].(string)
		}
		if !ok {
			return nil, "", source + " URI was not observed"
		}
		return map[string]any{"request.uri": route}, "", ""
	case "arg", "argument", "payload", "request.correlated":
		if strings.EqualFold(r.Hook, "request") {
			if recorded != source {
				return nil, "", source + " request argument was not observed"
			}
			if field != "request.correlated" {
				arg, ok := receiptString(attrs, "payload")
				if !ok {
					return nil, "", source + " request argument was not observed"
				}
				return map[string]any{"payload": arg}, "", ""
			}
		}
	}
	return attrs, message, ""
}
