package declarative

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

type Predicate struct {
	Field string `json:"field"`
	Op    string `json:"op"`
	Value string `json:"value"`
}

type Condition struct {
	Field    string
	Operator string
	Value    string
	Regex    *regexp.Regexp
}

var ConditionPattern = regexp.MustCompile(`^\s*([a-zA-Z0-9_.-]+)\s*(==|!=|not_contains|starts_with|ends_with|contains|matches|prefix)\s*(.+?)\s*$`)

func CompileRule(expression, kind, action string, when []Predicate) ([]Condition, error) {
	trimmed := strings.TrimSpace(expression)
	if trimmed == "" && len(when) == 0 {
		return nil, errors.New("is required")
	}
	if strings.Contains(strings.ToLower(strings.ReplaceAll(trimmed, " ", "")), "while(true)") {
		return nil, errors.New("contains a forbidden endless loop")
	}
	if kind != "" && kind != "builtin" && kind != "declarative" {
		return nil, errors.New("unsupported rule type")
	}
	if kind == "builtin" && len(when) > 0 {
		return nil, errors.New("builtin rule cannot specify when")
	}
	isCustom := kind == "declarative" || len(when) > 0
	if isCustom && action == "ignore" {
		return nil, errors.New("declarative rule action must be log or block")
	}
	var parts []string
	if trimmed != "" {
		parts = splitConjunction(trimmed)
	}
	if isCustom && len(parts)+len(when) > 16 {
		return nil, errors.New("too many declarative predicates")
	}
	conditions := make([]Condition, 0, len(parts))
	for _, predicate := range when {
		if err := ValidatePredicate(predicate.Field, predicate.Op, predicate.Value); err != nil {
			return nil, err
		}
		conditions = append(conditions, Condition{Field: predicate.Field, Operator: predicate.Op, Value: predicate.Value})
	}
	for _, part := range parts {
		condition, err := compileCondition(part)
		if err != nil {
			return nil, err
		}
		if isCustom && !IsField(condition.Field) {
			return nil, fmt.Errorf("unsupported declarative field %q", condition.Field)
		}
		conditions = append(conditions, condition)
	}
	return conditions, nil
}

// Split only between predicates. Operators inside a quoted sample are literal text.
func splitConjunction(input string) []string {
	var parts []string
	var quote byte
	start := 0
	for i := 0; i < len(input); i++ {
		ch := input[i]
		if quote != 0 {
			if ch == '\\' {
				i++
			} else if ch == quote {
				quote = 0
			}
			continue
		}
		if ch == '"' || ch == '\'' {
			quote = ch
			continue
		}
		if ch == '&' && i+1 < len(input) && input[i+1] == '&' {
			parts = append(parts, input[start:i])
			i++
			start = i + 1
		}
	}
	return append(parts, input[start:])
}

func compileCondition(input string) (Condition, error) {
	trimmed := strings.TrimSpace(input)
	if trimmed == "" {
		return Condition{}, errors.New("contains an empty condition")
	}
	matches := ConditionPattern.FindStringSubmatch(trimmed)
	if matches == nil {
		return Condition{Field: "any", Operator: "contains", Value: Unquote(trimmed)}, nil
	}
	value := Unquote(matches[3])
	if value == "" {
		return Condition{}, errors.New("condition value is required")
	}
	condition := Condition{
		Field:    strings.ToLower(matches[1]),
		Operator: strings.ToLower(matches[2]),
		Value:    value,
	}
	if IsField(condition.Field) {
		if err := ValidatePredicate(condition.Field, condition.Operator, condition.Value); err != nil {
			return Condition{}, err
		}
	} else if !IsEventField(condition.Field) {
		return Condition{}, fmt.Errorf("field %q is not supported", condition.Field)
	}
	if condition.Operator == "matches" || condition.Field == "arg.matches" {
		regex, err := regexp.Compile(value)
		if err != nil {
			return Condition{}, fmt.Errorf("regex is invalid: %v", err)
		}
		condition.Regex = regex
	}
	return condition, nil
}
