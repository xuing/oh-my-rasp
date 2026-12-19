package control

import (
	"errors"
	"fmt"
	"regexp"
	"regexp/syntax"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/ohmyrasp/control-plane/internal/declarative"
)

// AlertCondition is one clause of an alert rule in the API's vocabulary. A
// rule's clauses all have to hold. The rule stores them as one line of text
// (`hook == sql && severity at_least high`); ParseAlertConditions and
// FormatAlertConditions are the only two ways in and out of that text, and
// the matcher runs the clauses they produce.
type AlertCondition struct {
	Field    string
	Operator string
	Value    string
}

// Condition fields and operators, as the API names them.
const (
	AlertFieldSeverity  = "severity"
	AlertFieldHook      = "hook"
	AlertFieldAlgorithm = "algorithm"
	AlertFieldType      = "type"

	AlertOpEquals      = "equals"
	AlertOpNotEquals   = "not_equals"
	AlertOpContains    = "contains"
	AlertOpNotContains = "not_contains"
	AlertOpStartsWith  = "starts_with"
	AlertOpEndsWith    = "ends_with"
	AlertOpMatches     = "matches"
	AlertOpAtLeast     = "at_least"

	// MaxAlertConditions and MaxAlertConditionValue bound what a rule may
	// store; rules saved earlier are read without them.
	MaxAlertConditions     = 16
	MaxAlertConditionValue = 200
)

var (
	alertFields    = []string{AlertFieldSeverity, AlertFieldHook, AlertFieldAlgorithm, AlertFieldType}
	alertOperators = []string{AlertOpEquals, AlertOpNotEquals, AlertOpContains, AlertOpNotContains, AlertOpStartsWith, AlertOpEndsWith, AlertOpMatches, AlertOpAtLeast}

	// Stored text spells equals and not_equals as symbols and keeps older
	// spellings of fields and of starts_with readable.
	storedFieldNames = map[string]string{
		"severity": AlertFieldSeverity, "event.severity": AlertFieldSeverity,
		"event_type": AlertFieldType, "type": AlertFieldType, "event.type": AlertFieldType,
		"hook": AlertFieldHook, "event.hook": AlertFieldHook,
		"algorithm": AlertFieldAlgorithm, "event.algorithm": AlertFieldAlgorithm,
	}
	storedOperatorNames = map[string]string{
		"==": AlertOpEquals, "!=": AlertOpNotEquals, "prefix": AlertOpStartsWith,
		"contains": AlertOpContains, "not_contains": AlertOpNotContains, "starts_with": AlertOpStartsWith,
		"ends_with": AlertOpEndsWith, "matches": AlertOpMatches, "at_least": AlertOpAtLeast,
	}
	alertClausePattern = regexp.MustCompile(`^\s*([a-zA-Z0-9_.-]+)\s*(==|!=|not_contains|starts_with|ends_with|contains|matches|prefix|at_least)\s*(.+?)\s*$`)

	// severityRanks orders the severities at_least compares. An event with
	// any other severity ranks below all of them.
	severityRanks = map[string]int{"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
)

// AlertConditionError says why a stored condition cannot be read.
type AlertConditionError struct {
	// Clause is the 1-based position of the clause in the stored text.
	Clause  int
	Message string
}

func (e AlertConditionError) Error() string {
	return fmt.Sprintf("Condition %d %s", e.Clause, e.Message)
}

// alertClause is a condition ready to match events.
type alertClause struct {
	AlertCondition
	regex *regexp.Regexp
	rank  int
}

// conditionFault is the first problem with one condition: the member it is
// about ("/value"), the field error code and a message that reads after the
// member's name.
type conditionFault struct {
	member  string
	code    string
	message string
}

// ParseAlertConditions reads a stored condition. An empty text or "true"
// holds for every event and has no clauses. Text that cannot be read, because
// of an unknown field, an unusable value or an invalid expression, returns an
// AlertConditionError, and the rule never fires.
func ParseAlertConditions(stored string) ([]AlertCondition, error) {
	clauses, err := parseAlertClauses(stored)
	if err != nil {
		return nil, err
	}
	conditions := make([]AlertCondition, len(clauses))
	for i, clause := range clauses {
		conditions[i] = clause.AlertCondition
	}
	return conditions, nil
}

func parseAlertClauses(stored string) ([]alertClause, error) {
	stored = strings.TrimSpace(stored)
	if stored == "" || strings.EqualFold(stored, "true") {
		return nil, nil
	}
	parts := strings.Split(stored, "&&")
	clauses := make([]alertClause, 0, len(parts))
	for i, part := range parts {
		matches := alertClausePattern.FindStringSubmatch(part)
		if matches == nil {
			return nil, AlertConditionError{Clause: i + 1, Message: "is not written as field, operator and value."}
		}
		field, ok := storedFieldNames[strings.ToLower(matches[1])]
		if !ok {
			return nil, AlertConditionError{Clause: i + 1, Message: fmt.Sprintf("names the unknown field %q.", matches[1])}
		}
		condition := AlertCondition{Field: field, Operator: storedOperatorNames[matches[2]], Value: readStoredValue(matches[3])}
		clause, fault := compileAlertCondition(condition, false)
		if fault != nil {
			return nil, AlertConditionError{Clause: i + 1, Message: "has a value that " + fault.message + "."}
		}
		clauses = append(clauses, clause)
	}
	return clauses, nil
}

// FormatAlertConditions writes conditions in the stored form. It does not
// check them; CompileAlertConditions does.
func FormatAlertConditions(conditions []AlertCondition) string {
	if len(conditions) == 0 {
		return "true"
	}
	parts := make([]string, len(conditions))
	for i, c := range conditions {
		operator := c.Operator
		switch operator {
		case AlertOpEquals:
			operator = "=="
		case AlertOpNotEquals:
			operator = "!="
		}
		parts[i] = c.Field + " " + operator + " " + writeStoredValue(c.Value)
	}
	return strings.Join(parts, " && ")
}

// writeStoredValue spells a value so that readStoredValue returns it as it is.
// Most values are written bare. One the legacy reader would trim (spaces or
// quotes at its ends) is written in double quotes, with backslash and double
// quote escaped, which the legacy reader strips and the reader below undoes.
func writeStoredValue(value string) string {
	if declarative.Unquote(value) == value {
		return value
	}
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(value) + `"`
}

// readStoredValue is the value a stored clause carries. A double-quoted value
// whose content escapes every backslash and double quote is written by
// writeStoredValue and read back whole. Anything else is a legacy value, which
// loses its surrounding spaces and quotes.
func readStoredValue(raw string) string {
	if len(raw) >= 2 && raw[0] == '"' && raw[len(raw)-1] == '"' {
		if value, ok := unescapeStoredValue(raw[1 : len(raw)-1]); ok {
			return value
		}
	}
	return declarative.Unquote(raw)
}

func unescapeStoredValue(content string) (string, bool) {
	var value strings.Builder
	for i := 0; i < len(content); i++ {
		switch c := content[i]; {
		case c == '"':
			return "", false
		case c == '\\':
			if i++; i == len(content) || content[i] != '\\' && content[i] != '"' {
				return "", false
			}
			value.WriteByte(content[i])
		default:
			value.WriteByte(c)
		}
	}
	return value.String(), true
}

// CompileAlertConditions checks conditions a caller submits and returns them
// as stored text. Field errors point into the request's "conditions" member.
func CompileAlertConditions(conditions []AlertCondition) (string, []FieldError) {
	var problems []FieldError
	if len(conditions) > MaxAlertConditions {
		problems = append(problems, FieldError{Path: "/conditions", Code: FieldTooLong, Message: fmt.Sprintf("must have at most %d conditions", MaxAlertConditions)})
	}
	for i, condition := range conditions {
		if _, fault := compileAlertCondition(condition, true); fault != nil {
			problems = append(problems, FieldError{Path: fmt.Sprintf("/conditions/%d%s", i, fault.member), Code: fault.code, Message: fault.message})
		}
	}
	if len(problems) > 0 {
		return "", problems
	}
	return FormatAlertConditions(conditions), nil
}

// compileAlertCondition checks one condition and prepares it for matching.
// Submitted conditions are held to the limits the API declares; stored ones
// only to what the matcher needs.
func compileAlertCondition(c AlertCondition, submitted bool) (alertClause, *conditionFault) {
	clause := alertClause{AlertCondition: c, rank: -1}
	if !slices.Contains(alertFields, c.Field) {
		return clause, &conditionFault{"/field", FieldInvalidFormat, "must be severity, hook, algorithm or type"}
	}
	if !slices.Contains(alertOperators, c.Operator) {
		return clause, &conditionFault{"/operator", FieldInvalidFormat, "must be one of " + strings.Join(alertOperators, ", ")}
	}
	if c.Value == "" {
		return clause, &conditionFault{"/value", FieldRequired, "is required"}
	}
	if submitted {
		switch {
		case utf8.RuneCountInString(c.Value) > MaxAlertConditionValue:
			return clause, &conditionFault{"/value", FieldTooLong, fmt.Sprintf("must be at most %d characters", MaxAlertConditionValue)}
		case strings.Contains(c.Value, "&&"):
			return clause, &conditionFault{"/value", FieldInvalidFormat, "must not contain &&"}
		case strings.IndexFunc(c.Value, unicode.IsControl) >= 0:
			return clause, &conditionFault{"/value", FieldInvalidFormat, "must not contain line breaks or control characters"}
		}
	}
	switch c.Operator {
	case AlertOpMatches:
		compiled, err := regexp.Compile(c.Value)
		if err != nil {
			reason := ""
			var syntaxErr *syntax.Error
			if errors.As(err, &syntaxErr) {
				reason = " (" + string(syntaxErr.Code) + ")"
			}
			return clause, &conditionFault{"/value", FieldInvalidFormat, "must be a valid regular expression" + reason}
		}
		clause.regex = compiled
	case AlertOpAtLeast:
		if c.Field != AlertFieldSeverity {
			return clause, &conditionFault{"/operator", FieldNotAllowed, "at_least applies to the severity field only"}
		}
		rank, ok := severityRanks[strings.ToLower(c.Value)]
		if !ok {
			return clause, &conditionFault{"/value", FieldInvalidFormat, "must be critical, high, medium, low or info"}
		}
		clause.rank = rank
	}
	return clause, nil
}

func (c alertClause) matches(event SecurityEvent) bool {
	switch c.Field {
	case AlertFieldSeverity:
		if c.Operator == AlertOpAtLeast {
			rank, ok := severityRanks[strings.ToLower(event.Severity)]
			return ok && rank >= c.rank
		}
		return c.matchesText(event.Severity)
	case AlertFieldType:
		return c.matchesText(event.Type)
	case AlertFieldHook:
		return c.matchesText(event.Hook)
	case AlertFieldAlgorithm:
		return c.matchesAlgorithm(event.Algorithm)
	}
	return false
}

func (c alertClause) matchesText(target string) bool {
	lowerTarget, lowerValue := strings.ToLower(target), strings.ToLower(c.Value)
	switch c.Operator {
	case AlertOpEquals:
		return lowerTarget == lowerValue
	case AlertOpNotEquals:
		return lowerTarget != lowerValue
	case AlertOpContains:
		return strings.Contains(lowerTarget, lowerValue)
	case AlertOpNotContains:
		return !strings.Contains(lowerTarget, lowerValue)
	case AlertOpStartsWith:
		return strings.HasPrefix(lowerTarget, lowerValue)
	case AlertOpEndsWith:
		return strings.HasSuffix(lowerTarget, lowerValue)
	case AlertOpMatches:
		return c.regex.MatchString(target)
	}
	return false
}

// matchesAlgorithm compares an event's algorithm and its aliases (the same
// algorithm under the older Java agent names) with the condition's value,
// which may itself be an alias.
func (c alertClause) matchesAlgorithm(eventAlgorithm string) bool {
	switch c.Operator {
	case AlertOpEquals:
		return algorithmsEqual(eventAlgorithm, c.Value)
	case AlertOpNotEquals:
		return !algorithmsEqual(eventAlgorithm, c.Value)
	case AlertOpMatches:
		return anyString(algorithmMatchValues(eventAlgorithm), c.regex.MatchString)
	}
	needles := []string{strings.ToLower(c.Value)}
	if IsKnownAlgorithm(c.Value) {
		needles = append(needles, strings.ToLower(CanonicalAlgorithm(c.Value)))
	}
	found := func(test func(candidate, needle string) bool) bool {
		return anyString(algorithmMatchValues(eventAlgorithm), func(candidate string) bool {
			return anyString(needles, func(needle string) bool { return test(strings.ToLower(candidate), needle) })
		})
	}
	switch c.Operator {
	case AlertOpContains:
		return found(strings.Contains)
	case AlertOpNotContains:
		return !found(strings.Contains)
	case AlertOpStartsWith:
		return found(strings.HasPrefix)
	case AlertOpEndsWith:
		return found(strings.HasSuffix)
	}
	return false
}
