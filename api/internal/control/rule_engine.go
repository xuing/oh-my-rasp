package control

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/ohmyrasp/control-plane/internal/declarative"
)

// A version holds 1..MaxRulesPerVersion rules whose JSON encoding is at most
// MaxEncodedRulesBytes and whose cost in the daemon's control file is at most
// MaxEscapedRulesBytes (control_file_budget.go).
const (
	MaxRulesPerVersion   = 500
	MaxEncodedRulesBytes = 512 << 10
)

// RuleValidation lists the problems of a rule list; pointers are into the
// submitted body.
type RuleValidation struct {
	Valid    bool
	Problems []FieldError
}

// ValidateRules checks rules as a version would store them. One validator
// serves validation requests and version creation; problems point at
// /rules/{i}/{member}, and /rules/{i}/when/{j}/{field|op|value} for
// declarative predicates. Ids are checked and the sizes are measured on the rules
// as stored, minted ids included; a request with no policy cannot know which
// ids a policy would mint, so only the room they take is accounted for.
func ValidateRules(rules []Rule) RuleValidation {
	_, problems := checkRules("", rules)
	return RuleValidation{Valid: len(problems) == 0, Problems: problems}
}

// checkRules validates rules for a version of the policy and returns them as
// stored.
func checkRules(policyID string, rules []Rule) ([]Rule, []FieldError) {
	problems := []FieldError{}
	switch {
	case len(rules) == 0:
		return nil, append(problems, FieldError{Path: "/rules", Code: FieldTooShort, Message: "must hold at least one rule"})
	case len(rules) > MaxRulesPerVersion:
		return nil, append(problems, FieldError{Path: "/rules", Code: FieldTooLong, Message: fmt.Sprintf("must hold at most %d rules", MaxRulesPerVersion)})
	}
	for i, rule := range rules {
		problems = append(problems, ValidateRule(rule, fmt.Sprintf("/rules/%d", i))...)
	}
	stored := MintRuleIDs(policyID, NormalizeRules(rules))
	ids := make(map[string]bool, len(stored))
	for i, rule := range stored {
		if ids[rule.ID] {
			problems = append(problems, FieldError{Path: fmt.Sprintf("/rules/%d/id", i), Code: FieldConflict, Message: "repeats the id of an earlier rule"})
		}
		ids[rule.ID] = true
	}
	if len(problems) == 0 {
		encoded, err := json.Marshal(stored)
		switch escaped := EscapedRulesBytes(encoded); {
		case err != nil || len(encoded) > MaxEncodedRulesBytes:
			problems = append(problems, FieldError{Path: "/rules", Code: FieldTooLong, Message: "must encode to at most 512 KiB"})
		case escaped > MaxEscapedRulesBytes:
			problems = append(problems, FieldError{Path: "/rules", Code: FieldTooLong, Message: fmt.Sprintf(
				"must fit the daemon's control file, where each quote and backslash costs a byte more: %d bytes there, at most %d", escaped, MaxEscapedRulesBytes)})
		}
	}
	return stored, problems
}

var ruleProblemCodes = map[declarative.Kind]string{
	declarative.Invalid:    FieldInvalid,
	declarative.Missing:    FieldRequired,
	declarative.Malformed:  FieldInvalidFormat,
	declarative.NotAllowed: FieldNotAllowed,
	declarative.TooLong:    FieldTooLong,
}

// ValidateRule checks one rule; its problems point below the pointer at.
func ValidateRule(rule Rule, at string) []FieldError {
	var problems []FieldError
	add := func(member string, code string, message string) {
		problems = append(problems, FieldError{Path: at + "/" + member, Code: code, Message: message})
	}
	if strings.TrimSpace(rule.Name) == "" {
		add("name", FieldRequired, "is required")
	}
	conditions, err := declarative.CompileRule(rule.Expression, rule.Type, rule.Action, rule.Algorithm, rule.When)
	switch {
	case strings.TrimSpace(rule.Hook) == "":
		add("hook", FieldRequired, "is required")
	case !isSupportedPolicyHook(rule.Hook) && !namesAlgorithm(rule, conditions, func(id string) bool { return wasHookOf(rule.Hook, id) }):
		add("hook", FieldInvalid, "is not a supported hook")
	case isSupportedPolicyAlgorithm(rule.Hook, rule.Algorithm):
	case AlgorithmHook(CanonicalAlgorithm(rule.Algorithm)) == "":
		add("algorithm", FieldInvalid, "is not a supported algorithm")
	default:
		add("algorithm", FieldNotAllowed, "is not an algorithm of this hook")
	}
	if rule.Action != "" && !slices.Contains([]string{"log", "block", "ignore"}, rule.Action) {
		add("action", FieldInvalid, "must be log, block or ignore")
	}
	if rule.Severity != "" && !slices.Contains([]string{"critical", "high", "medium", "low", "info"}, rule.Severity) {
		add("severity", FieldInvalid, "must be critical, high, medium, low or info")
	}
	switch rule.URISource {
	case "", "wrapper":
	case uriSourceContainer:
		if rule.Type == "builtin" {
			add("uriSource", FieldNotAllowed, "is for declarative rules")
		}
	default:
		add("uriSource", FieldInvalid, "must be wrapper or container")
	}
	for j, tag := range rule.Tags {
		if strings.TrimSpace(tag) == "" {
			add(fmt.Sprintf("tags/%d", j), FieldRequired, "is empty")
		}
	}
	if len(rule.When) > declarative.MaxPredicates {
		add("when", FieldTooLong, fmt.Sprintf("must hold at most %d predicates", declarative.MaxPredicates))
	} else if err != nil {
		var problem declarative.Problem
		if errors.As(err, &problem) {
			add(problem.Member, ruleProblemCodes[problem.Kind], problem.Reason)
		} else {
			add("expression", FieldInvalid, "is invalid")
		}
	} else if reason := contradiction(rule, conditions); reason != "" {
		add("expression", FieldConflict, reason)
	}
	return problems
}

// uriSourceContainer has a rule read the URI the servlet container dispatched.
const uriSourceContainer = "container"

// contradiction is why the rule could never match: a condition that excludes
// the hook or the algorithm the rule itself names. It is empty when none does.
func contradiction(rule Rule, conditions []declarative.Condition) string {
	hook, algorithm := asciiLowerTrim(rule.Hook), CanonicalAlgorithm(rule.Algorithm)
	for _, c := range conditions {
		if c.Operator != "==" && c.Operator != "!=" {
			continue
		}
		wants := c.Operator == "=="
		switch strings.TrimPrefix(c.Field, "event.") {
		case "hook":
			if (asciiLowerTrim(c.Value) == hook) != wants {
				return fmt.Sprintf("asks for %s, so the rule could never match: its hook is %s", conditionText(c), hook)
			}
		case "algorithm":
			if algorithm != "" {
				if algorithmsEqual(c.Value, algorithm) != wants {
					return fmt.Sprintf("asks for %s, so the rule could never match: its algorithm is %s", conditionText(c), algorithm)
				}
			} else if owner := AlgorithmHook(c.Value); wants && owner != "" && owner != hook && !wasHookOf(hook, c.Value) {
				return fmt.Sprintf("asks for %s, so the rule could never match: that algorithm belongs to the hook %s", conditionText(c), owner)
			}
		}
	}
	return ""
}

func conditionText(c declarative.Condition) string {
	return fmt.Sprintf(`%s %s "%s"`, c.Field, c.Operator, c.Value)
}

// Clone returns the rule with tags, predicates and flags of its own.
func (r Rule) Clone() Rule {
	r.Tags, r.When = slices.Clone(r.Tags), slices.Clone(r.When)
	if r.OutsideRequest != nil {
		outside := *r.OutsideRequest
		r.OutsideRequest = &outside
	}
	return r
}

// CloneRules returns copies of rules that share nothing with them, so a store
// and its callers never see each other's later changes.
func CloneRules(rules []Rule) []Rule {
	if rules == nil {
		return nil
	}
	cloned := make([]Rule, len(rules))
	for i, rule := range rules {
		cloned[i] = rule.Clone()
	}
	return cloned
}

// NormalizeRules returns rules as a version stores them: empty lists made
// canonical, text kept as written (whitespace in an expression changes what
// it matches, so nothing is trimmed anywhere). Ids are kept as given;
// MintRuleIDs then derives the blank ones from the content, before the digest
// a version is found by, so the same rules submitted again find it.
func NormalizeRules(rules []Rule) []Rule {
	normalized := make([]Rule, len(rules))
	for i, rule := range rules {
		rule = rule.Clone()
		if rule.Tags == nil {
			rule.Tags = []string{}
		}
		if len(rule.When) == 0 {
			rule.When = nil
		}
		normalized[i] = rule
	}
	return normalized
}

// RulesDigest identifies normalized rules by content, so a version with the
// same rules is found instead of created again.
func RulesDigest(rules []Rule) string {
	encoded, _ := json.Marshal(rules)
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:])
}

// MintRuleIDs gives each rule without an id one derived from the policy, the
// rule's position and its content, so submitting the same rules again names
// the same rules and finds the version that holds them.
func MintRuleIDs(policyID string, normalized []Rule) []Rule {
	minted := CloneRules(normalized)
	for i := range minted {
		if minted[i].ID == "" {
			encoded, _ := json.Marshal(minted[i])
			sum := sha256.Sum256(fmt.Appendf(nil, "%s\x00%d\x00%s", policyID, i, encoded))
			minted[i].ID = "rul_" + hex.EncodeToString(sum[:8])
		}
	}
	return minted
}

// TestRule asks the rule of the event and reports every check, those after a
// failed one included. An event that does not say its hook or algorithm is
// taken to be of the rule's. When only the lack of the URI the rule reads
// keeps it from matching, the result says so instead of claiming a mismatch.
func TestRule(rule Rule, event SecurityEvent) RuleTestResult {
	result := RuleTestResult{Action: rule.Action, Algorithm: rule.Algorithm, Checks: []RuleCheck{}}
	conditions, err := declarative.CompileRule(rule.Expression, rule.Type, rule.Action, rule.Algorithm, rule.When)
	if err != nil {
		return result
	}
	check := func(member string, expected string, actual string, matched bool) {
		result.Checks = append(result.Checks, RuleCheck{Path: "/" + member, Expected: expected, Actual: cutText(actual, maxCheckedText), Matched: matched})
	}
	if rule.Hook != "" {
		// As in the agent, the hook only counts for a rule that does not name the algorithm: beside an old ID it is an old hook.
		named := namesAlgorithm(rule, conditions, func(id string) bool { return algorithmsEqual(id, event.Algorithm) })
		check("hook", rule.Hook, event.Hook, event.Hook == "" || strings.EqualFold(rule.Hook, event.Hook) || named)
	}
	if rule.Algorithm != "" {
		check("algorithm", rule.Algorithm, event.Algorithm, event.Algorithm == "" || algorithmsEqual(rule.Algorithm, event.Algorithm))
	}
	for _, condition := range conditions {
		seen, unobserved := event, ""
		seen.Attributes, seen.Message, unobserved = declarative.RequestEvidence(rule.URISource, rule.Hook, condition.Field, event.Attributes, event.Message)
		if unobserved != "" {
			result.Checks = append(result.Checks, RuleCheck{Path: "/" + condition.Member, Expected: conditionText(condition), Unobserved: unobserved})
			result.Unobserved = unobserved
			continue
		}
		check(condition.Member, conditionText(condition), conditionActual(condition, seen), conditionMatches(condition, seen))
	}
	if slices.ContainsFunc(result.Checks, func(c RuleCheck) bool { return !c.Matched && c.Unobserved == "" }) {
		result.Unobserved = ""
	}
	result.Matched = !slices.ContainsFunc(result.Checks, func(c RuleCheck) bool { return !c.Matched })
	result.Confidence = ruleMatchConfidence(rule, conditions, event, result.Matched)
	return result
}

// maxCheckedText is how many characters of an event's value a check shows.
const maxCheckedText = 500

func cutText(text string, characters int) string {
	seen := 0
	for i := range text {
		if seen == characters {
			return text[:i]
		}
		seen++
	}
	return text
}

// conditionActual is what conditionMatches holds the condition to, as text;
// empty for "any", which reads the whole event.
func conditionActual(c declarative.Condition, event SecurityEvent) string {
	switch {
	case c.Field == "any":
		return ""
	case declarative.IsField(c.Field):
		return strings.Join(declarative.AttributeValues(c.Field, c.Operator, event.Message, event.Attributes), ", ")
	case c.Field == "algorithm" || c.Field == "event.algorithm":
		return event.Algorithm
	}
	return strings.Join(ruleEventValues(event, c.Field), ", ")
}

func conditionMatches(c declarative.Condition, event SecurityEvent) bool {
	if declarative.IsField(c.Field) {
		return declarative.MatchAttributes(c.Field, c.Operator, c.Value, c.Regex, event.Message, event.Attributes)
	}
	if c.Field == "algorithm" || c.Field == "event.algorithm" {
		return matchAlgorithmCondition(event.Algorithm, c.Operator, c.Value, c.Regex)
	}
	values := ruleEventValues(event, c.Field)
	switch c.Operator {
	case "==":
		if c.Field == "any" && IsKnownAlgorithm(c.Value) {
			canonical := CanonicalAlgorithm(c.Value)
			return anyString(values, func(value string) bool {
				return strings.EqualFold(value, c.Value) || strings.EqualFold(value, canonical)
			})
		}
		return anyString(values, func(value string) bool { return strings.EqualFold(value, c.Value) })
	case "!=":
		if c.Field == "any" && IsKnownAlgorithm(c.Value) {
			canonical := CanonicalAlgorithm(c.Value)
			return !anyString(values, func(value string) bool {
				return strings.EqualFold(value, c.Value) || strings.EqualFold(value, canonical)
			})
		}
		return !anyString(values, func(value string) bool { return strings.EqualFold(value, c.Value) })
	case "matches":
		return anyString(values, func(value string) bool { return c.Regex.MatchString(value) })
	default:
		needle := strings.ToLower(c.Value)
		canonicalNeedle := ""
		if c.Field == "any" && IsKnownAlgorithm(c.Value) {
			canonicalNeedle = strings.ToLower(CanonicalAlgorithm(c.Value))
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

func ruleMatchConfidence(rule Rule, conditions []declarative.Condition, event SecurityEvent, matched bool) int {
	if !matched {
		return 0
	}
	if rule.Algorithm != "" && event.Algorithm != "" && algorithmsEqual(rule.Algorithm, event.Algorithm) {
		return 95
	}
	for _, condition := range conditions {
		if condition.Operator == "==" || condition.Operator == "matches" {
			return 90
		}
	}
	return 80
}

func anyString(values []string, match func(string) bool) bool {
	for _, value := range values {
		if match(value) {
			return true
		}
	}
	return false
}

func isSupportedPolicyHook(hook string) bool {
	normalized := asciiLowerTrim(hook)
	return slices.ContainsFunc(Algorithms, func(a Algorithm) bool { return a.Hook == normalized })
}

func isSupportedPolicyAlgorithm(hook string, algorithm string) bool {
	return asciiLowerTrim(algorithm) == "" || AlgorithmHook(algorithm) == asciiLowerTrim(hook) || wasHookOf(hook, algorithm)
}

// wasHookOf reports whether policies were stored with the hook beside an old ID of the algorithm.
func wasHookOf(hook string, algorithm string) bool {
	return slices.Contains(formerHooks[CanonicalAlgorithm(algorithm)], asciiLowerTrim(hook))
}

// namesAlgorithm reports whether an ID that the rule asks for, in its algorithm or in a condition, is one that is wanted.
func namesAlgorithm(rule Rule, conditions []declarative.Condition, wanted func(id string) bool) bool {
	if asciiLowerTrim(rule.Algorithm) != "" && wanted(rule.Algorithm) {
		return true
	}
	return slices.ContainsFunc(conditions, func(c declarative.Condition) bool {
		return c.Operator == "==" && strings.TrimPrefix(c.Field, "event.") == "algorithm" && wanted(c.Value)
	})
}

// DefaultPolicyRules are the rules a policy starts with, all with the action:
// block, or log for a first rollout that only reports.
func DefaultPolicyRules(action string) []Rule {
	rules := []Rule{}
	for _, algorithm := range Algorithms {
		if !algorithm.Default {
			continue
		}
		rules = append(rules, Rule{
			Name:        algorithm.Title,
			Hook:        algorithm.Hook,
			Algorithm:   algorithm.ID,
			Action:      action,
			Severity:    declarative.DefaultHookSeverity(algorithm.Hook),
			Tags:        []string{"default", algorithm.Hook},
			Description: algorithm.Description,
		})
	}
	return rules
}
