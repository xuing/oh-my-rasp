package control

import (
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// SystemSettings are the organization-wide settings. A member is the empty
// string while it is not set.
type SystemSettings struct {
	// PublicURL is the address agents use to reach the API.
	PublicURL string
	// AgentMinimumVersion is the oldest agent version not flagged outdated.
	AgentMinimumVersion string
	// UpdatedAt and UpdatedBy say who last changed any member; they are the
	// zero time and nil until someone has.
	UpdatedAt time.Time
	UpdatedBy *RecordedActor
}

const (
	maxPublicURLLength           = 2048
	maxAgentMinimumVersionLength = 40
)

// AgentVersionGrammar is the grammar of the versions agents report and of the
// minimum a system sets: semantic versioning 2.0.0 (semver.org), which the
// contract's pattern for the minimum repeats.
const AgentVersionGrammar = `^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)` +
	`(?:-((?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*))?` +
	`(?:\+[0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*)?$`

var agentVersionPattern = regexp.MustCompile(AgentVersionGrammar)

// SettingChange is what a request does to one setting: set it, clear it, or
// (neither) leave it. Setting and clearing at once is refused.
type SettingChange struct {
	Set   *string
	Clear bool
}

// SystemSettingsChange is a change to the system settings, naming only the
// members it touches.
type SystemSettingsChange struct {
	PublicURL           SettingChange
	AgentMinimumVersion SettingChange
}

// Normalize checks the change member by member and reports every member that
// breaks the contract.
func (c SystemSettingsChange) Normalize() error {
	var fields []FieldError
	for _, member := range []struct {
		path     string
		change   SettingChange
		validate func(string) *FieldError
	}{
		{"/public_url", c.PublicURL, validatePublicURL},
		{"/agent_minimum_version", c.AgentMinimumVersion, validateAgentMinimumVersion},
	} {
		switch {
		case member.change.Set != nil && member.change.Clear:
			fields = append(fields, FieldError{Path: member.path, Code: FieldNotAllowed, Message: "cannot be set and cleared in one request"})
		case member.change.Set != nil:
			if problem := member.validate(*member.change.Set); problem != nil {
				problem.Path = member.path
				fields = append(fields, *problem)
			}
		}
	}
	if len(fields) > 0 {
		return ValidationError{Fields: fields}
	}
	return nil
}

func validatePublicURL(raw string) *FieldError {
	invalid := func(message string) *FieldError {
		return &FieldError{Code: FieldInvalidFormat, Message: message}
	}
	switch {
	case utf8.RuneCountInString(raw) > maxPublicURLLength:
		return &FieldError{Code: FieldTooLong, Message: fmt.Sprintf("must be at most %d characters", maxPublicURLLength)}
	case strings.IndexFunc(raw, unicode.IsSpace) >= 0:
		return invalid("must not hold spaces")
	case strings.ContainsAny(raw, "?#"):
		return invalid("must not hold a query or fragment")
	}
	if err := ValidateHTTPURL(raw); err != nil {
		return invalid(err.Error())
	}
	// ValidateHTTPURL parsed it; a port that is not a number in range is the
	// one fault parsing leaves.
	if port := portOf(raw); port != "" {
		if number, err := strconv.Atoi(port); err != nil || number < 1 || number > 65535 {
			return invalid("must have a port from 1 to 65535")
		}
	}
	return nil
}

func portOf(raw string) string {
	parsed, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return parsed.Port()
}

func validateAgentMinimumVersion(raw string) *FieldError {
	switch {
	case utf8.RuneCountInString(raw) > maxAgentMinimumVersionLength:
		return &FieldError{Code: FieldTooLong, Message: fmt.Sprintf("must be at most %d characters", maxAgentMinimumVersionLength)}
	case !agentVersionPattern.MatchString(raw):
		return &FieldError{Code: FieldInvalidFormat, Message: "must be a semantic version such as 1.4.0"}
	}
	return nil
}

// Apply returns the settings after the change, and what it changed as the
// audit details record it: each member that now holds another value, with
// the value it held and the one it holds. The details are empty when the
// change alters nothing, and the caller then writes nothing. The change must
// be normalized. UpdatedAt and UpdatedBy are the caller's to set.
func (s SystemSettings) Apply(change SystemSettingsChange) (SystemSettings, map[string]any) {
	details := map[string]any{}
	apply := func(name string, current *string, change SettingChange) {
		next := *current
		switch {
		case change.Set != nil:
			next = *change.Set
		case change.Clear:
			next = ""
		}
		if next == *current {
			return
		}
		details[name] = map[string]any{"from": settingText(*current), "to": settingText(next)}
		*current = next
	}
	apply("public_url", &s.PublicURL, change.PublicURL)
	apply("agent_minimum_version", &s.AgentMinimumVersion, change.AgentMinimumVersion)
	return s, details
}

// settingText is a setting's value as an audit entry says it: null while it
// is not set.
func settingText(value string) any {
	if value == "" {
		return nil
	}
	return value
}
