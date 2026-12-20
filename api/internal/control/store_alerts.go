package control

import (
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// copied returns the delivery with copies of the times it points to, so a
// caller holding a delivery and the store never share one.
func (d AlertDelivery) copied() AlertDelivery {
	for _, at := range []**time.Time{&d.DeliveredAt, &d.LeaseUntil, &d.NextAttemptAt, &d.DispatchingAt} {
		if *at != nil {
			copied := **at
			*at = &copied
		}
	}
	return d
}

// after reports whether t is set and later than now.
func after(t *time.Time, now time.Time) bool {
	return t != nil && t.After(now)
}

var (
	alertEventTypes = []string{"attack", "hook", "performance", "crash", "error", "dependency"}
	alertSeverities = []string{"critical", "high", "medium", "low"}
)

// PrepareAlertRule normalizes and checks a rule to store. The condition is
// stored text, which this version wrote; every problem is reported at once.
func PrepareAlertRule(input AlertRule, now time.Time) (AlertRule, error) {
	input.LegacyCondition = false
	input.ApplicationID = strings.TrimSpace(input.ApplicationID)
	input.Name = strings.TrimSpace(input.Name)
	input.EventType = strings.ToLower(strings.TrimSpace(input.EventType))
	input.Severity = strings.ToLower(strings.TrimSpace(input.Severity))
	input.Condition = strings.TrimSpace(input.Condition)
	input.Target = strings.TrimSpace(input.Target)
	if input.Condition == "" {
		input.Condition = "true"
	}
	problems := slices.Concat(
		checkAlertName(input.Name), checkAlertDescription(input.Description), checkAlertEventType(input.EventType),
		checkAlertSeverity(input.Severity), checkAlertCondition(input.Condition, false), CheckAlertTarget(input.Target),
	)
	if len(problems) > 0 {
		return AlertRule{}, ValidationError{Fields: problems}
	}
	if input.CreatedAt.IsZero() {
		input.CreatedAt = now
	}
	input.UpdatedAt = now
	return input, nil
}

// Empty reports whether the patch changes nothing: it names no member, only
// the revision it was prepared against.
func (p AlertRulePatch) Empty() bool {
	p.ExpectedRevision = 0
	return p == AlertRulePatch{}
}

// Check reports the problems of the members the patch sets.
func (p AlertRulePatch) Check() []FieldError {
	var problems []FieldError
	if p.Name != nil {
		problems = append(problems, checkAlertName(strings.TrimSpace(*p.Name))...)
	}
	if p.Description != nil {
		problems = append(problems, checkAlertDescription(*p.Description)...)
	}
	if p.EventType != nil {
		problems = append(problems, checkAlertEventType(strings.ToLower(strings.TrimSpace(*p.EventType)))...)
	}
	if p.Severity != nil {
		problems = append(problems, checkAlertSeverity(strings.ToLower(strings.TrimSpace(*p.Severity)))...)
	}
	if p.Condition != nil {
		problems = append(problems, checkAlertCondition(strings.TrimSpace(*p.Condition), false)...)
	}
	if p.Target != nil {
		problems = append(problems, CheckAlertTarget(strings.TrimSpace(*p.Target))...)
	}
	return problems
}

// ApplyAlertRulePatch returns current with the patch's members replaced.
// Members the patch leaves out are not checked again, so a rule saved before
// conditions and targets were validated stays editable.
func ApplyAlertRulePatch(current AlertRule, patch AlertRulePatch, now time.Time) (AlertRule, error) {
	if patch.Empty() {
		return AlertRule{}, InvalidField("", FieldRequired, "must set at least one member")
	}
	if problems := patch.Check(); len(problems) > 0 {
		return AlertRule{}, ValidationError{Fields: problems}
	}
	if patch.Name != nil {
		current.Name = strings.TrimSpace(*patch.Name)
	}
	if patch.Description != nil {
		current.Description = *patch.Description
	}
	if patch.Enabled != nil {
		current.Enabled = *patch.Enabled
	}
	if patch.EventType != nil {
		current.EventType = strings.ToLower(strings.TrimSpace(*patch.EventType))
	}
	if patch.Severity != nil {
		current.Severity = strings.ToLower(strings.TrimSpace(*patch.Severity))
	}
	if patch.Condition != nil {
		current.Condition, current.LegacyCondition = strings.TrimSpace(*patch.Condition), false
		if current.Condition == "" {
			current.Condition = "true"
		}
	}
	if patch.Target != nil {
		current.Target = strings.TrimSpace(*patch.Target)
	}
	current.UpdatedAt = now
	return current, nil
}

func checkAlertName(name string) []FieldError {
	switch {
	case name == "":
		return []FieldError{{Path: "/name", Code: FieldRequired, Message: "is required"}}
	case utf8.RuneCountInString(name) > 120:
		return []FieldError{{Path: "/name", Code: FieldTooLong, Message: "must be at most 120 characters"}}
	}
	return nil
}

func checkAlertDescription(description string) []FieldError {
	if utf8.RuneCountInString(description) > 500 {
		return []FieldError{{Path: "/description", Code: FieldTooLong, Message: "must be at most 500 characters"}}
	}
	return nil
}

func checkAlertEventType(eventType string) []FieldError {
	switch {
	case eventType == "":
		return []FieldError{{Path: "/event_type", Code: FieldRequired, Message: "is required"}}
	case !slices.Contains(alertEventTypes, eventType):
		return []FieldError{{Path: "/event_type", Code: FieldInvalidFormat, Message: "must be one of " + strings.Join(alertEventTypes, ", ")}}
	}
	return nil
}

func checkAlertSeverity(severity string) []FieldError {
	switch {
	case severity == "":
		return []FieldError{{Path: "/severity", Code: FieldRequired, Message: "is required"}}
	case !slices.Contains(alertSeverities, severity):
		return []FieldError{{Path: "/severity", Code: FieldInvalidFormat, Message: "must be one of " + strings.Join(alertSeverities, ", ")}}
	}
	return nil
}

func checkAlertCondition(stored string, legacy bool) []FieldError {
	var unreadable AlertConditionError
	if _, err := ParseAlertConditions(stored, legacy); errors.As(err, &unreadable) {
		return []FieldError{{Path: "/conditions", Code: FieldInvalidFormat, Message: fmt.Sprintf("clause %d %s", unreadable.Clause, unreadable.Message)}}
	}
	return nil
}

// CheckAlertTarget checks a webhook target a caller submits.
func CheckAlertTarget(target string) []FieldError {
	switch {
	case target == "":
		return []FieldError{{Path: "/target", Code: FieldRequired, Message: "is required"}}
	case utf8.RuneCountInString(target) > 2048:
		return []FieldError{{Path: "/target", Code: FieldTooLong, Message: "must be at most 2048 characters"}}
	}
	if problem := AlertTargetProblem(target); problem != "" {
		return []FieldError{{Path: "/target", Code: FieldInvalidFormat, Message: problem}}
	}
	return nil
}

// AlertTargetProblem says why a webhook target cannot be delivered to, or
// returns "" for an http(s) URL without credentials.
func AlertTargetProblem(target string) string {
	parsed, err := url.Parse(target)
	if err != nil || parsed.Hostname() == "" || parsed.Opaque != "" {
		return "must be an http or https URL"
	}
	if scheme := strings.ToLower(parsed.Scheme); scheme != "http" && scheme != "https" {
		return "must be an http or https URL"
	}
	if parsed.User != nil {
		return "must not contain a user name or password"
	}
	return ""
}

// MatchAlertRule reports whether an event fires the rule: its type, then
// every condition. A condition that cannot be read never fires.
func MatchAlertRule(rule AlertRule, event SecurityEvent) bool {
	if !rule.Enabled || rule.DeletedAt != nil || rule.EventType != event.Type {
		return false
	}
	if rule.ApplicationID != "" && rule.ApplicationID != event.ApplicationID {
		return false
	}
	clauses, err := parseAlertClauses(rule.Condition, rule.LegacyCondition)
	if err != nil {
		return false
	}
	for _, clause := range clauses {
		if !clause.matches(event) {
			return false
		}
	}
	return true
}

// NewAlertDelivery is the delivery of an event that fired the rule, with the
// rule's owner and activation as they are at queue time.
func NewAlertDelivery(rule AlertRule, event SecurityEvent, now time.Time) AlertDelivery {
	return AlertDelivery{
		ID:                NewID("adl"),
		ApplicationID:     event.ApplicationID,
		AlertRuleID:       rule.ID,
		AlertRuleName:     rule.Name,
		EventID:           event.ID,
		EventType:         event.Type,
		Severity:          rule.Severity,
		Target:            rule.Target,
		Status:            "queued",
		CreatedAt:         now,
		RuleApplicationID: rule.ApplicationID,
		RuleActivation:    rule.Activation,
	}
}
