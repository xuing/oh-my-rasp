package control

import (
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

func ensureRuleIDs(rules []Rule) {
	for i := range rules {
		if rules[i].ID == "" {
			rules[i].ID = newID("rul")
		}
	}
}

func ValidateRules(rules []Rule) RuleValidation {
	var errors []string
	for i, rule := range rules {
		if strings.TrimSpace(rule.Name) == "" {
			errors = append(errors, fmt.Sprintf("rules[%d].name is required", i))
		}
		if strings.TrimSpace(rule.Hook) == "" {
			errors = append(errors, fmt.Sprintf("rules[%d].hook is required", i))
		}
		if !isSupportedPolicyHook(rule.Hook) {
			errors = append(errors, fmt.Sprintf("rules[%d].hook is not supported", i))
		}
		if strings.TrimSpace(rule.Expression) == "" {
			errors = append(errors, fmt.Sprintf("rules[%d].expression is required", i))
		} else if _, err := compileRuleExpression(rule.Expression); err != nil {
			errors = append(errors, fmt.Sprintf("rules[%d].expression %s", i, err.Error()))
		}
		if rule.Action != "" && !contains([]string{"log", "block", "ignore"}, rule.Action) {
			errors = append(errors, fmt.Sprintf("rules[%d].action must be log, block, or ignore", i))
		}
		if rule.Severity != "" && !contains([]string{"critical", "high", "medium", "low", "info"}, rule.Severity) {
			errors = append(errors, fmt.Sprintf("rules[%d].severity is not supported", i))
		}
		if rule.Algorithm != "" && !isSupportedPolicyAlgorithm(rule.Hook, rule.Algorithm) {
			errors = append(errors, fmt.Sprintf("rules[%d].algorithm is not supported for hook %s", i, rule.Hook))
		}
	}
	return RuleValidation{Valid: len(errors) == 0, Errors: errors}
}

func TestRule(rule Rule, event SecurityEvent) RuleTestResult {
	conditions, err := compileRuleExpression(rule.Expression)
	if err != nil {
		return RuleTestResult{Matched: false, Action: rule.Action, Algorithm: rule.Algorithm, Confidence: 0}
	}
	matched := ruleMatchesEvent(rule, conditions, event)
	confidence := ruleMatchConfidence(rule, conditions, event, matched)
	return RuleTestResult{Matched: matched, Action: rule.Action, Algorithm: rule.Algorithm, Confidence: confidence}
}

type ruleCondition struct {
	field    string
	operator string
	value    string
	regex    *regexp.Regexp
}

var ruleConditionPattern = regexp.MustCompile(`^\s*([a-zA-Z0-9_.-]+)\s*(==|!=|contains|matches)\s*(.+?)\s*$`)

func compileRuleExpression(expression string) ([]ruleCondition, error) {
	trimmed := strings.TrimSpace(expression)
	if trimmed == "" {
		return nil, errors.New("is required")
	}
	if strings.Contains(strings.ToLower(strings.ReplaceAll(trimmed, " ", "")), "while(true)") {
		return nil, errors.New("contains a forbidden endless loop")
	}
	parts := strings.Split(trimmed, "&&")
	conditions := make([]ruleCondition, 0, len(parts))
	for _, part := range parts {
		condition, err := compileRuleCondition(part)
		if err != nil {
			return nil, err
		}
		conditions = append(conditions, condition)
	}
	return conditions, nil
}

func compileRuleCondition(input string) (ruleCondition, error) {
	trimmed := strings.TrimSpace(input)
	if trimmed == "" {
		return ruleCondition{}, errors.New("contains an empty condition")
	}
	matches := ruleConditionPattern.FindStringSubmatch(trimmed)
	if matches == nil {
		return ruleCondition{field: "any", operator: "contains", value: unquoteRuleValue(trimmed)}, nil
	}
	value := unquoteRuleValue(matches[3])
	if value == "" {
		return ruleCondition{}, errors.New("condition value is required")
	}
	condition := ruleCondition{
		field:    strings.ToLower(matches[1]),
		operator: strings.ToLower(matches[2]),
		value:    value,
	}
	if !isSupportedRuleField(condition.field) {
		return ruleCondition{}, fmt.Errorf("field %q is not supported", condition.field)
	}
	if condition.operator == "matches" {
		regex, err := regexp.Compile(value)
		if err != nil {
			return ruleCondition{}, fmt.Errorf("regex is invalid: %v", err)
		}
		condition.regex = regex
	}
	return condition, nil
}

func ruleMatchesEvent(rule Rule, conditions []ruleCondition, event SecurityEvent) bool {
	if rule.Hook != "" && event.Hook != "" && !strings.EqualFold(rule.Hook, event.Hook) {
		return false
	}
	if rule.Algorithm != "" && event.Algorithm != "" {
		ruleAlg := asciiLowerTrim(rule.Algorithm)
		ruleHook := asciiLowerTrim(rule.Hook)
		if ruleHook == "" || ruleAlg != ruleHook+"_match" {
			if !algorithmsEqual(rule.Algorithm, event.Algorithm) {
				return false
			}
		}
	}
	for _, condition := range conditions {
		if !condition.matches(event) {
			return false
		}
	}
	return true
}

func (c ruleCondition) matches(event SecurityEvent) bool {
	if c.field == "algorithm" || c.field == "event.algorithm" {
		return matchAlgorithmCondition(event.Algorithm, c.operator, c.value, c.regex)
	}
	values := ruleEventValues(event, c.field)
	switch c.operator {
	case "==":
		if c.field == "any" && IsKnownAlgorithm(c.value) {
			canonical := CanonicalAlgorithm(c.value)
			return anyString(values, func(value string) bool {
				return strings.EqualFold(value, c.value) || strings.EqualFold(value, canonical)
			})
		}
		return anyString(values, func(value string) bool { return strings.EqualFold(value, c.value) })
	case "!=":
		if c.field == "any" && IsKnownAlgorithm(c.value) {
			canonical := CanonicalAlgorithm(c.value)
			return !anyString(values, func(value string) bool {
				return strings.EqualFold(value, c.value) || strings.EqualFold(value, canonical)
			})
		}
		return !anyString(values, func(value string) bool { return strings.EqualFold(value, c.value) })
	case "matches":
		return anyString(values, func(value string) bool { return c.regex.MatchString(value) })
	default:
		needle := strings.ToLower(c.value)
		canonicalNeedle := ""
		if c.field == "any" && IsKnownAlgorithm(c.value) {
			canonicalNeedle = strings.ToLower(CanonicalAlgorithm(c.value))
		}
		return anyString(values, func(value string) bool {
			lower := strings.ToLower(value)
			if strings.Contains(lower, needle) {
				return true
			}
			return canonicalNeedle != "" && strings.Contains(lower, canonicalNeedle)
		})
	}
}

func matchAlgorithmCondition(eventAlgorithm string, operator string, value string, regex *regexp.Regexp) bool {
	switch operator {
	case "==":
		return algorithmsEqual(eventAlgorithm, value)
	case "!=":
		return !algorithmsEqual(eventAlgorithm, value)
	case "matches":
		if regex == nil {
			return false
		}
		return anyString(algorithmMatchValues(eventAlgorithm), func(candidate string) bool {
			return regex.MatchString(candidate)
		})
	default:
		candidates := algorithmMatchValues(eventAlgorithm)
		needle := strings.ToLower(value)
		canonicalNeedle := ""
		if IsKnownAlgorithm(value) {
			canonicalNeedle = strings.ToLower(CanonicalAlgorithm(value))
		}
		return anyString(candidates, func(candidate string) bool {
			lower := strings.ToLower(candidate)
			if strings.Contains(lower, needle) {
				return true
			}
			return canonicalNeedle != "" && strings.Contains(lower, canonicalNeedle)
		})
	}
}

func algorithmsEqual(a string, b string) bool {
	ca := CanonicalAlgorithm(a)
	cb := CanonicalAlgorithm(b)
	if ca == "" && cb == "" {
		return true
	}
	return ca != "" && ca == cb
}

func algorithmMatchValues(algorithm string) []string {
	canonical := CanonicalAlgorithm(algorithm)
	if canonical == "" || canonical == algorithm {
		return []string{algorithm}
	}
	return []string{algorithm, canonical}
}

func ruleEventValues(event SecurityEvent, field string) []string {
	switch field {
	case "any":
		values := []string{event.Message, event.Hook, event.Algorithm, event.Severity}
		if canonical := CanonicalAlgorithm(event.Algorithm); canonical != "" && canonical != event.Algorithm {
			values = append(values, canonical)
		}
		for key, value := range event.Attributes {
			values = append(values, key, fmt.Sprint(value))
		}
		return values
	case "message", "event.message":
		return []string{event.Message}
	case "hook", "event.hook":
		return []string{event.Hook}
	case "algorithm", "event.algorithm":
		return algorithmMatchValues(event.Algorithm)
	case "severity", "event.severity":
		return []string{event.Severity}
	default:
		key := strings.TrimPrefix(field, "attributes.")
		key = strings.TrimPrefix(key, "event.attributes.")
		if value, ok := event.Attributes[key]; ok {
			return []string{fmt.Sprint(value)}
		}
		return nil
	}
}

func ruleMatchConfidence(rule Rule, conditions []ruleCondition, event SecurityEvent, matched bool) int {
	if !matched {
		return 0
	}
	if rule.Algorithm != "" && event.Algorithm != "" && algorithmsEqual(rule.Algorithm, event.Algorithm) {
		return 95
	}
	for _, condition := range conditions {
		if condition.operator == "==" || condition.operator == "matches" {
			return 90
		}
	}
	return 80
}

func unquoteRuleValue(value string) string {
	return strings.Trim(strings.TrimSpace(value), `"'`)
}

func anyString(values []string, match func(string) bool) bool {
	for _, value := range values {
		if match(value) {
			return true
		}
	}
	return false
}

func isSupportedRuleField(field string) bool {
	if strings.HasPrefix(field, "attributes.") || strings.HasPrefix(field, "event.attributes.") {
		return true
	}
	return contains([]string{"any", "message", "event.message", "hook", "event.hook", "algorithm", "event.algorithm", "severity", "event.severity"}, field)
}

func isSupportedPolicyHook(hook string) bool {
	_, ok := AuthorablePolicyAlgorithms[asciiLowerTrim(hook)]
	return ok
}

func isSupportedPolicyAlgorithm(hook string, algorithm string) bool {
	normalizedHook := asciiLowerTrim(hook)
	normalizedAlgorithm := asciiLowerTrim(algorithm)
	if normalizedAlgorithm == "" {
		return true
	}
	if normalizedAlgorithm == normalizedHook+"_match" {
		return isSupportedPolicyHook(normalizedHook)
	}
	algHook := AlgorithmHook(CanonicalAlgorithm(algorithm))
	return algHook != "" && algHook == normalizedHook
}

func SupportedPolicyAlgorithmCatalog() PolicyAlgorithmCatalog {
	hooks := make([]string, 0, len(AuthorablePolicyAlgorithms))
	for hook := range AuthorablePolicyAlgorithms {
		hooks = append(hooks, hook)
	}
	sort.Strings(hooks)
	items := make([]PolicyAlgorithm, 0, len(hooks))
	for _, hook := range hooks {
		algorithms := append([]string(nil), AuthorablePolicyAlgorithms[hook]...)
		sort.Strings(algorithms)
		items = append(items, PolicyAlgorithm{Hook: hook, Algorithms: algorithms})
	}
	return PolicyAlgorithmCatalog{Items: items}
}

func DefaultPolicyRules() []Rule {
	hooks := make([]string, 0, len(DefaultPolicyAlgorithms))
	for hook := range DefaultPolicyAlgorithms {
		hooks = append(hooks, hook)
	}
	sort.Strings(hooks)
	rules := make([]Rule, 0)
	for _, hook := range hooks {
		algorithms := append([]string(nil), DefaultPolicyAlgorithms[hook]...)
		sort.Strings(algorithms)
		for _, algorithm := range algorithms {
			rules = append(rules, Rule{
				Name:        defaultPolicyRuleName(algorithm),
				Hook:        hook,
				Algorithm:   algorithm,
				Action:      "block",
				Severity:    defaultPolicySeverity(hook),
				Expression:  fmt.Sprintf(`algorithm == "%s"`, algorithm),
				Tags:        []string{"default", hook},
				Description: "Built-in default detector rule restored from the algorithm catalog.",
			})
		}
	}
	return rules
}

func defaultPolicyRuleName(algorithm string) string {
	name := strings.ReplaceAll(algorithm, "_", " ")
	return "Default " + name
}

func defaultPolicySeverity(hook string) string {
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
