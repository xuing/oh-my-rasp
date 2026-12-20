package control

import (
	"cmp"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// FleetCounts are the agents of an application that are not ignored.
type FleetCounts struct {
	Total  int `json:"total"`
	Online int `json:"online"`
}

// ApplicationPatch changes an application; a nil member stays as it is.
type ApplicationPatch struct {
	// ExpectedRevision is the revision the edit was prepared against.
	ExpectedRevision int64
	Name             *string
	Description      *string
}

// EnvironmentPatch changes an environment; a nil member stays as it is.
type EnvironmentPatch struct {
	// ExpectedRevision is the revision the edit was prepared against.
	ExpectedRevision int64
	Name             *string
	Kind             *string
}

// ApplicationSecret is a freshly minted secret. The plaintext exists only in
// the answer to the rotation that minted it.
type ApplicationSecret struct {
	Secret  string
	Preview string
	Version int64
}

// Environment kinds. Anything else a row holds (the retired "custom", a
// value written by hand) reads as EnvironmentKindOther.
const (
	EnvironmentKindProduction  = "production"
	EnvironmentKindStaging     = "staging"
	EnvironmentKindTest        = "test"
	EnvironmentKindDevelopment = "development"
	EnvironmentKindOther       = "other"
)

// IsEnvironmentKind reports whether kind is one a request may name.
func IsEnvironmentKind(kind string) bool {
	switch kind {
	case EnvironmentKindProduction, EnvironmentKindStaging, EnvironmentKindTest, EnvironmentKindDevelopment, EnvironmentKindOther:
		return true
	}
	return false
}

// NormalizeEnvironmentKind is how a stored kind reads.
func NormalizeEnvironmentKind(stored string) string {
	if IsEnvironmentKind(stored) {
		return stored
	}
	return EnvironmentKindOther
}

const secretPreviewTail = 8

// SecretPreview is the last 8 characters of a secret, enough to recognise it,
// and only when the secret has at least 16, so at least half stays hidden. A
// shorter secret (an operator-chosen bootstrap secret) or one that is not
// valid UTF-8 has no preview.
func SecretPreview(secret string) (string, bool) {
	if !utf8.ValidString(secret) || utf8.RuneCountInString(secret) < 2*secretPreviewTail {
		return "", false
	}
	start := len(secret)
	for range secretPreviewTail {
		_, size := utf8.DecodeLastRuneInString(secret[:start])
		start -= size
	}
	return secret[start:], true
}

// SortEnvironments puts environments in the order every read and every
// create response shows them: by name.
func SortEnvironments(environments []Environment) {
	slices.SortFunc(environments, func(a, b Environment) int {
		return cmp.Or(strings.Compare(a.Name, b.Name), strings.Compare(a.ID, b.ID))
	})
}

// ErrSecretVersionStale answers a rotation that read an older secret version
// than the stored one: another rotation landed in between.
var ErrSecretVersionStale = ConflictError{
	Resource: "application",
	Field:    "/expected_secret_version",
	Message:  "The secret was rotated after you loaded it. Review the latest version and try again.",
}

// ErrEnvironmentInUse answers the deletion of an environment that still has
// agents registered in it.
func ErrEnvironmentInUse(agents int) ConflictError {
	noun := "agents are"
	if agents == 1 {
		noun = "agent is"
	}
	return ConflictError{
		Resource: "environment",
		Message:  fmt.Sprintf("%d %s still registered in this environment. Delete them or let them re-register elsewhere first.", agents, noun),
	}
}

const (
	maxApplicationNameLength  = 80
	maxEnvironmentNameLength  = 40
	maxDescriptionLength      = 500
	maxApplicationEnvironment = 10
)

// ValidateApplicationCreate checks a create request against the contract: the
// name, description and each initial environment. Every problem is reported.
func ValidateApplicationCreate(name string, description string, environments []Environment) error {
	var fields []FieldError
	fields = appendApplicationNameProblem(fields, "/name", name)
	fields = appendDescriptionProblem(fields, "/description", description)
	if len(environments) > maxApplicationEnvironment {
		fields = append(fields, FieldError{Path: "/environments", Code: FieldTooLong, Message: "must have at most " + strconv.Itoa(maxApplicationEnvironment) + " items"})
	}
	seen := make(map[string]int, len(environments))
	for i, env := range environments {
		prefix := "/environments/" + strconv.Itoa(i)
		fields = appendEnvironmentNameProblem(fields, prefix+"/name", env.Name)
		fields = appendEnvironmentKindProblem(fields, prefix+"/kind", env.Kind)
		if _, ok := seen[env.Name]; ok && env.Name != "" {
			return ConflictError{Resource: "environment", Field: prefix + "/name", Message: ErrEnvironmentNameTaken.Message}
		}
		seen[env.Name] = i
	}
	return fieldsError(fields)
}

// ValidateApplicationPatch checks an update request.
func ValidateApplicationPatch(patch ApplicationPatch) error {
	if patch.Name == nil && patch.Description == nil {
		return InvalidField("", FieldRequired, "must change at least one member")
	}
	var fields []FieldError
	if patch.Name != nil {
		fields = appendApplicationNameProblem(fields, "/name", *patch.Name)
	}
	if patch.Description != nil {
		fields = appendDescriptionProblem(fields, "/description", *patch.Description)
	}
	return fieldsError(fields)
}

// ValidateEnvironmentCreate checks a create request; the kind is required.
func ValidateEnvironmentCreate(env Environment) error {
	var fields []FieldError
	fields = appendEnvironmentNameProblem(fields, "/name", env.Name)
	fields = appendEnvironmentKindProblem(fields, "/kind", env.Kind)
	return fieldsError(fields)
}

// ValidateEnvironmentPatch checks an update request.
func ValidateEnvironmentPatch(patch EnvironmentPatch) error {
	if patch.Name == nil && patch.Kind == nil {
		return InvalidField("", FieldRequired, "must change at least one member")
	}
	var fields []FieldError
	if patch.Name != nil {
		fields = appendEnvironmentNameProblem(fields, "/name", *patch.Name)
	}
	if patch.Kind != nil {
		fields = appendEnvironmentKindProblem(fields, "/kind", *patch.Kind)
	}
	return fieldsError(fields)
}

func fieldsError(fields []FieldError) error {
	if len(fields) == 0 {
		return nil
	}
	return ValidationError{Fields: fields}
}

// appendApplicationNameProblem enforces 1..80 characters that neither start
// nor end with whitespace (the contract's pattern ^\S(.*\S)?$) and that
// Postgres can store.
func appendApplicationNameProblem(fields []FieldError, path string, name string) []FieldError {
	switch {
	case name == "":
		return append(fields, FieldError{Path: path, Code: FieldRequired, Message: "is required"})
	case utf8.RuneCountInString(name) > maxApplicationNameLength:
		return append(fields, FieldError{Path: path, Code: FieldTooLong, Message: "must be at most " + strconv.Itoa(maxApplicationNameLength) + " characters"})
	case strings.TrimFunc(name, unicode.IsSpace) != name:
		return append(fields, FieldError{Path: path, Code: FieldInvalidFormat, Message: "must not start or end with a space"})
	case strings.ContainsAny(name, "\n\r\u2028\u2029"):
		return append(fields, FieldError{Path: path, Code: FieldInvalidFormat, Message: "must be on one line"})
	case strings.ContainsRune(name, 0):
		return append(fields, FieldError{Path: path, Code: FieldInvalidFormat, Message: "must not contain null characters"})
	}
	return fields
}

func appendDescriptionProblem(fields []FieldError, path string, description string) []FieldError {
	switch {
	case utf8.RuneCountInString(description) > maxDescriptionLength:
		return append(fields, FieldError{Path: path, Code: FieldTooLong, Message: "must be at most " + strconv.Itoa(maxDescriptionLength) + " characters"})
	case strings.ContainsRune(description, 0):
		return append(fields, FieldError{Path: path, Code: FieldInvalidFormat, Message: "must not contain null characters"})
	}
	return fields
}

// appendEnvironmentNameProblem enforces 1..40 characters of the contract's
// pattern ^[a-z0-9][a-z0-9-]*$.
func appendEnvironmentNameProblem(fields []FieldError, path string, name string) []FieldError {
	switch {
	case name == "":
		return append(fields, FieldError{Path: path, Code: FieldRequired, Message: "is required"})
	case len(name) > maxEnvironmentNameLength:
		return append(fields, FieldError{Path: path, Code: FieldTooLong, Message: "must be at most " + strconv.Itoa(maxEnvironmentNameLength) + " characters"})
	case !isEnvironmentName(name):
		return append(fields, FieldError{Path: path, Code: FieldInvalidFormat, Message: "must use lowercase letters, digits and hyphens, starting with a letter or digit"})
	}
	return fields
}

func isEnvironmentName(name string) bool {
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		case c == '-' && i > 0:
		default:
			return false
		}
	}
	return true
}

func appendEnvironmentKindProblem(fields []FieldError, path string, kind string) []FieldError {
	switch {
	case kind == "":
		return append(fields, FieldError{Path: path, Code: FieldRequired, Message: "is required"})
	case !IsEnvironmentKind(kind):
		return append(fields, FieldError{Path: path, Code: FieldInvalidFormat, Message: "must be production, staging, test, development or other"})
	}
	return fields
}
