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
	// Member is where the rule holds the condition, relative to the rule:
	// "expression", or "when/2".
	Member   string
	Field    string
	Operator string
	Value    string
	Regex    *regexp.Regexp
}

var ConditionPattern = regexp.MustCompile(`^\s*([a-zA-Z0-9_.-]+)\s*(==|!=|not_contains|starts_with|ends_with|contains|matches|prefix)\s*(.+?)\s*$`)

// Kind classifies a Problem, so callers can report a machine-readable reason.
type Kind int

const (
	// Invalid is any other problem, such as a word outside the supported set or
	// an expression that does not parse.
	Invalid Kind = iota
	// Missing is a required member that is absent or blank.
	Missing
	// Malformed is a value not in its format, such as a regular expression.
	Malformed
	// NotAllowed is a value supported in general but refused in this rule.
	NotAllowed
	// TooLong is a value over its size limit.
	TooLong
)

// Problem is why a rule does not compile. Member is a JSON pointer relative to
// the rule ("expression", "when/2/value") and Reason reads after its name.
type Problem struct {
	Member string
	Kind   Kind
	Reason string
}

func (p Problem) Error() string { return strings.ReplaceAll(p.Member, "/", ".") + " " + p.Reason }

// MaxPredicates is how many conditions a declarative rule may combine.
const MaxPredicates = 16

// CompileRule compiles a rule's expression, then its predicates, into the
// conditions it adds to its hook and algorithm. Only a built-in rule that
// names an algorithm may add none. A failure is a Problem.
func CompileRule(expression, kind, action, algorithm string, when []Predicate) ([]Condition, error) {
	trimmed := strings.TrimSpace(expression)
	if trimmed == "" && len(when) == 0 && (kind == "declarative" || strings.TrimSpace(algorithm) == "") {
		return nil, Problem{Member: "expression", Kind: Missing, Reason: "is required"}
	}
	if strings.Contains(strings.ToLower(strings.ReplaceAll(trimmed, " ", "")), "while(true)") {
		return nil, Problem{Member: "expression", Kind: NotAllowed, Reason: "contains a forbidden endless loop"}
	}
	if kind != "" && kind != "builtin" && kind != "declarative" {
		return nil, Problem{Member: "type", Kind: Invalid, Reason: "must be builtin or declarative"}
	}
	if kind == "builtin" && len(when) > 0 {
		return nil, Problem{Member: "when", Kind: NotAllowed, Reason: "is not allowed in a builtin rule"}
	}
	isCustom := kind == "declarative" || len(when) > 0
	if isCustom && action == "ignore" {
		return nil, Problem{Member: "action", Kind: NotAllowed, Reason: "must be log or block in a declarative rule"}
	}
	var parts []string
	if trimmed != "" {
		parts = splitConjunction(trimmed)
	}
	if isCustom && len(parts)+len(when) > MaxPredicates {
		return nil, Problem{Member: "when", Kind: TooLong, Reason: fmt.Sprintf("combines more than %d conditions with the expression", MaxPredicates)}
	}
	predicates := make([]Condition, 0, len(when))
	for j, predicate := range when {
		if err := ValidatePredicate(predicate.Field, predicate.Op, predicate.Value); err != nil {
			var problem Problem
			if errors.As(err, &problem) {
				problem.Member = fmt.Sprintf("when/%d/%s", j, problem.Member)
				return nil, problem
			}
			return nil, err
		}
		predicates = append(predicates, Condition{Member: fmt.Sprintf("when/%d", j), Field: predicate.Field, Operator: predicate.Op, Value: predicate.Value})
	}
	conditions := make([]Condition, 0, len(parts)+len(when))
	for _, part := range parts {
		condition, err := compileCondition(part)
		if err != nil {
			return nil, Problem{Member: "expression", Kind: Invalid, Reason: "is invalid: " + err.Error()}
		}
		if isCustom && !IsField(condition.Field) {
			return nil, Problem{Member: "expression", Kind: Invalid, Reason: fmt.Sprintf("uses %q, which is not a declarative field", condition.Field)}
		}
		condition.Member = "expression"
		conditions = append(conditions, condition)
	}
	return append(conditions, predicates...), nil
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
			return Condition{}, errors.New("its value is not a valid regular expression")
		}
		condition.Regex = regex
	}
	return condition, nil
}
