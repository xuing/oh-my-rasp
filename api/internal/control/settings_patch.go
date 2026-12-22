package control

import (
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"
)

// settingField is one field a scope can set, under its contract name
// (SettingField), which is also its JSON pointer with "/" for ".".
type settingField struct {
	name  string
	isSet func(*SettingsFields) bool
	clear func(*SettingsFields)
	take  func(dst *SettingsFields, src *SettingsFields)
}

func field[T any](name string, at func(*SettingsFields) **T) settingField {
	return settingField{
		name:  name,
		isSet: func(f *SettingsFields) bool { return *at(f) != nil },
		clear: func(f *SettingsFields) { *at(f) = nil },
		take: func(dst *SettingsFields, src *SettingsFields) {
			if value := *at(src); value != nil {
				*at(dst) = value
			}
		},
	}
}

var settingFields = []settingField{
	field("hardening.mode", func(f *SettingsFields) **string { return &f.Hardening.Mode }),
	field("hardening.block_reflection_abuse", func(f *SettingsFields) **bool { return &f.Hardening.BlockReflectionAbuse }),
	field("hardening.block_process_execution", func(f *SettingsFields) **bool { return &f.Hardening.BlockProcessExecution }),
	field("hardening.outside_request", func(f *SettingsFields) **string { return &f.Hardening.OutsideRequest }),
	field("allowlist.enabled", func(f *SettingsFields) **bool { return &f.Allowlist.Enabled }),
	field("allowlist.entries", func(f *SettingsFields) **[]string { return &f.Allowlist.Entries }),
	field("decision_model", func(f *SettingsFields) **DecisionModel { return &f.DecisionModel }),
}

// Names lists the fields set, in contract order.
func (f SettingsFields) Names() []string {
	names := []string{}
	for _, field := range settingFields {
		if field.isSet(&f) {
			names = append(names, field.name)
		}
	}
	return names
}

// SettingsPatch changes one scope's settings. Hardening and Allowlist set the
// members they carry, DecisionModel replaces the scope's model, and Clear
// names fields (SettingField) that stop being set at this scope.
// ExpectedRevision is the revision the change was made against.
type SettingsPatch struct {
	ExpectedRevision string
	Hardening        *HardeningFields
	Allowlist        *AllowlistFields
	DecisionModel    *DecisionModelInput
	Clear            []string
}

// SettingsChange is a validated SettingsPatch.
type SettingsChange struct {
	expectedRevision string
	set              SettingsFields
	clear            []settingField
}

// PrepareSettingsPatch validates a patch on its own: the request's shape and
// every value it sets. ApplySettingsChange then checks it against the stored
// settings.
func PrepareSettingsPatch(patch SettingsPatch) (SettingsChange, error) {
	var problems fieldProblems
	change := SettingsChange{expectedRevision: patch.ExpectedRevision}
	if patch.ExpectedRevision == "" {
		problems.add("/expected_revision", FieldRequired, "is required")
	}
	if h := patch.Hardening; h != nil {
		if *h == (HardeningFields{}) {
			problems.add("/hardening", FieldInvalid, "must set at least one field")
		}
		change.set.Hardening = *h
	}
	if a := patch.Allowlist; a != nil {
		if a.Enabled == nil && a.Entries == nil {
			problems.add("/allowlist", FieldInvalid, "must set at least one field")
		}
		change.set.Allowlist = *a
	}
	problems = append(problems, validateSettingsFields(change.set)...)
	if input := patch.DecisionModel; input != nil {
		model, modelProblems := input.parse()
		problems = append(problems, modelProblems...)
		change.set.DecisionModel = &model
	}
	change.set = change.set.clone()
	named := map[string]bool{}
	for i, name := range patch.Clear {
		index := slices.IndexFunc(settingFields, func(f settingField) bool { return f.name == name })
		if index < 0 {
			problems.add("/clear/"+strconv.Itoa(i), FieldInvalidFormat, "is not a setting")
			continue
		}
		// A conflict is the setting's own: the form shows it beside the field
		// that was both set and cleared, not beside a list index nobody sees.
		path := settingPointer(name)
		switch {
		case named[name]:
			problems.add(path, FieldInvalid, "is cleared twice")
		case settingFields[index].isSet(&change.set):
			problems.add(path, FieldConflict, "is both set and cleared by this request")
		default:
			change.clear = append(change.clear, settingFields[index])
		}
		named[name] = true
	}
	if patch.Hardening == nil && patch.Allowlist == nil && patch.DecisionModel == nil && len(patch.Clear) == 0 {
		problems.add("", FieldRequired, "must set or clear at least one setting")
	}
	return change, problems.err()
}

// settingPointer is where a setting lives in a request: "hardening.mode" is
// /hardening/mode, "decision_model" is /decision_model.
func settingPointer(name string) string {
	return "/" + strings.ReplaceAll(name, ".", "/")
}

// AuditDetails records whose settings a change is to, by the names of the
// application and the environment, and which fields it sets and clears.
func (c SettingsChange) AuditDetails(scope SettingsScope, application string, environment string) map[string]any {
	cleared := make([]string, 0, len(c.clear))
	for _, field := range c.clear {
		cleared = append(cleared, field.name)
	}
	details := map[string]any{"name": application, "environment_id": scope.EnvironmentID, "set": c.set.Names(), "clear": cleared}
	if environment != "" {
		details["environment_name"] = environment
	}
	return details
}

// ApplySettingsChange checks a prepared change against the scope's stored
// settings and returns the fields the scope sets afterwards. A stale revision
// is a conflict; a change that leaves the fields as they were, or a result
// that is not valid as a whole (a stored value that today's rules refuse),
// is invalid. Call it under the lock that serializes the scope's writes.
func ApplySettingsChange(change SettingsChange, current ScopeSettings) (SettingsFields, error) {
	if change.expectedRevision != current.Revision {
		return SettingsFields{}, ErrSettingsChanged
	}
	next := current.Own.clone()
	for _, field := range settingFields {
		field.take(&next, &change.set)
	}
	for _, field := range change.clear {
		field.clear(&next)
	}
	if reflect.DeepEqual(next, current.Own) {
		return SettingsFields{}, InvalidField("", FieldInvalid, "changes nothing: every field already has the requested state")
	}
	if problems := validateSettingsFields(next); len(problems) > 0 {
		return SettingsFields{}, problems.err()
	}
	return next.clone(), nil
}

// ErrSettingsChanged answers a settings change made against a revision that
// is no longer current.
var ErrSettingsChanged = ConflictError{
	Resource:     "settings",
	Field:        "/expected_revision",
	FieldMessage: "no longer matches the current state",
	Message:      "These settings changed since they were loaded. Review the current settings and try again.",
}

// validateSettingsFields checks every field that is set against the rules a
// stored value must meet.
func validateSettingsFields(f SettingsFields) fieldProblems {
	var problems fieldProblems
	if mode := f.Hardening.Mode; mode != nil && *mode != HardeningMonitor && *mode != HardeningEnforce {
		problems.add("/hardening/mode", FieldInvalidFormat, "must be monitor or enforce")
	}
	if outside := f.Hardening.OutsideRequest; outside != nil && *outside != OutsideRequestBlock && *outside != OutsideRequestLog {
		problems.add("/hardening/outside_request", FieldInvalidFormat, "must be block or log")
	}
	if entries := f.Allowlist.Entries; entries != nil {
		problems = append(problems, validatePatterns("/allowlist/entries", *entries, MaxAllowlistEntries, MaxAllowlistBytes, true)...)
	}
	if f.DecisionModel != nil {
		problems = append(problems, validateDecisionModel(*f.DecisionModel)...)
	}
	return problems
}

// validatePatterns checks a list of URI patterns: at most maxEntries, each at
// most maxBytes long without control characters, and non-empty if nonEmpty.
func validatePatterns(path string, patterns []string, maxEntries int, maxBytes int, nonEmpty bool) fieldProblems {
	var problems fieldProblems
	if len(patterns) > maxEntries {
		problems.add(path, FieldTooLong, fmt.Sprintf("must have at most %d entries", maxEntries))
		return problems
	}
	for i, pattern := range patterns {
		at := path + "/" + strconv.Itoa(i)
		switch {
		case nonEmpty && pattern == "":
			problems.add(at, FieldTooShort, "must not be empty")
		case len(pattern) > maxBytes:
			problems.add(at, FieldTooLong, fmt.Sprintf("must be at most %d bytes", maxBytes))
		case strings.ContainsFunc(pattern, isControl):
			problems.add(at, FieldInvalidFormat, "must not contain control characters")
		}
	}
	return problems
}

func isControl(r rune) bool { return r < 0x20 || r == 0x7f }

type fieldProblems []FieldError

func (p *fieldProblems) add(path string, code string, message string) {
	*p = append(*p, FieldError{Path: path, Code: code, Message: message})
}

func (p fieldProblems) err() error {
	if len(p) == 0 {
		return nil
	}
	return ValidationError{Fields: p}
}
