package control

import (
	"fmt"
	"regexp"
	"time"
	"unicode/utf8"
)

// SystemSettings are the installation-wide settings. A member is the empty
// string while it is not set.
type SystemSettings struct {
	// Revision advances with every console edit of the resource and with nothing
	// else; an edit names the revision it was prepared against.
	Revision int64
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

// PublicURLGrammar is the grammar of the public URL: http or https, a host (a
// name of ASCII letters, digits and ".-_~", or a bracketed IPv6 address), an
// optional port from 1 to 65535, and an optional path of RFC 3986 characters
// with any other written percent-encoded. No user name, query or fragment.
// Everything is ASCII and spelled so that Postgres accepts the same text, which
// the column's check repeats, so what the API stores the database holds.
const PublicURLGrammar = `^[Hh][Tt][Tt][Pp][Ss]?://(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9._~-]+)` +
	`(:0*([1-9]|[1-9][0-9]{1,3}|[1-5][0-9]{4}|6[0-4][0-9]{3}|65[0-4][0-9]{2}|655[0-2][0-9]|6553[0-5]))?` +
	`(/([A-Za-z0-9._~!$&'()*+,;=:@/-]|%[0-9A-Fa-f]{2})*)?$`

var publicURLPattern = regexp.MustCompile(PublicURLGrammar)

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
	// ExpectedRevision is the revision the edit was prepared against.
	ExpectedRevision    int64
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
	switch {
	case utf8.RuneCountInString(raw) > maxPublicURLLength:
		return &FieldError{Code: FieldTooLong, Message: fmt.Sprintf("must be at most %d characters", maxPublicURLLength)}
	case !publicURLPattern.MatchString(raw):
		return &FieldError{Code: FieldInvalidFormat, Message: "must be an http or https URL with a host, an optional port from 1 to 65535 and an optional path, and no user name, query or fragment; write any other character percent-encoded"}
	}
	return nil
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
