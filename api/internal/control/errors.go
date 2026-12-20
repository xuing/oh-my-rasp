package control

import (
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"
)

var (
	ErrNotFound      = errors.New("not found")
	ErrAgentNotFound = fmt.Errorf("%w: agent not found", ErrNotFound)
	ErrUnauthorized  = errors.New("unauthorized")
	// ErrInvalidCredentials answers every failed sign-in alike (unknown
	// email, wrong password, disabled user) so the answer reveals none of them.
	ErrInvalidCredentials = fmt.Errorf("%w: email or password is incorrect", ErrUnauthorized)
	ErrForbidden          = errors.New("forbidden")
	ErrInvalid            = errors.New("invalid")
	ErrConflict           = errors.New("conflict")
	ErrUnavailable        = errors.New("unavailable")
	// ErrInconsistentPlacement reports an agent stored under an environment
	// that belongs to another application, which nothing the agent can do
	// repairs. It is a server failure: an agent that read it as "not found"
	// would withdraw the policy it runs, and a state the operator has to
	// repair is no withdrawal.
	ErrInconsistentPlacement = fmt.Errorf("%w: the agent's environment does not belong to its application", ErrUnavailable)
	// ErrNotImplemented answers an operation the contract declares but this
	// build does not serve yet.
	ErrNotImplemented = errors.New("not implemented")
	// ErrLeaseLost reaches only the background workers that hold leases; no
	// request path returns it.
	ErrLeaseLost = errors.New("lease lost")
)

// Machine-readable reasons for FieldError.Code: exactly the closed list the
// contract's FieldError.code enumerates, which the console localizes.
const (
	FieldRequired      = "required"
	FieldInvalidType   = "invalid_type"
	FieldInvalidFormat = "invalid_format"
	FieldTooShort      = "too_short"
	FieldTooLong       = "too_long"
	FieldOutOfRange    = "out_of_range"
	FieldNotFound      = "not_found"
	FieldNotAllowed    = "not_allowed"
	FieldConflict      = "conflict"
	FieldIncorrect     = "incorrect"
	FieldInvalid       = "invalid"
)

// FieldError is one invalid request member. Path is a JSON pointer into the
// request body ("/rules/0/hook", "" for the whole body) and Message reads after
// the member's name ("must be a number").
type FieldError struct {
	Path    string
	Code    string
	Message string
}

// ValidationError reports invalid request members. It is ErrInvalid.
// Truncated says more members are invalid than Fields lists.
type ValidationError struct {
	Fields    []FieldError
	Truncated bool
}

// StorableText reports whether text can be stored: Postgres refuses NUL and
// bytes that are not UTF-8 in a text value, so no stored id, name or email
// contains either.
func StorableText(text string) bool {
	return utf8.ValidString(text) && !strings.ContainsRune(text, 0)
}

// InvalidField reports a single invalid request member.
func InvalidField(path string, code string, message string) ValidationError {
	return ValidationError{Fields: []FieldError{{Path: path, Code: code, Message: message}}}
}

func (e ValidationError) Error() string {
	if len(e.Fields) == 0 {
		return "The request has invalid members this answer does not list"
	}
	parts := make([]string, 0, len(e.Fields))
	for _, field := range e.Fields {
		parts = append(parts, FieldName(field.Path)+" "+field.Message)
	}
	return strings.Join(parts, "; ")
}

func (e ValidationError) Is(target error) bool { return target == ErrInvalid }

// FieldName renders a JSON pointer for people: "/rules/0/hook" is
// "rules.0.hook" and the empty pointer, the whole body, is "Request body".
func FieldName(pointer string) string {
	if pointer == "" {
		return "Request body"
	}
	tokens := strings.Split(strings.TrimPrefix(pointer, "/"), "/")
	for i, token := range tokens {
		tokens[i] = strings.NewReplacer("~1", "/", "~0", "~").Replace(token)
	}
	return strings.Join(tokens, ".")
}

// ConflictError reports a request that collides with stored state, such as a
// name already in use. It is ErrConflict. Field is the JSON pointer of the
// request member involved, empty when no single member is; FieldMessage reads
// after the member's name and defaults to "is already in use".
type ConflictError struct {
	Resource     string
	Field        string
	Message      string
	FieldMessage string
	// Current is the resource as it is now, for a conflict the caller
	// resolves by looking at it (a stale revision). The API answers with it.
	Current any
}

func (e ConflictError) Error() string { return e.Message }

func (e ConflictError) Is(target error) bool { return target == ErrConflict }

// Uniqueness conflicts the store reports, so a duplicate reads the same
// whether a check or a constraint caught it.
var (
	ErrApplicationNameTaken = ConflictError{Resource: "application", Field: "/name", Message: "An application with this name already exists."}
	ErrEnvironmentNameTaken = ConflictError{Resource: "environment", Field: "/name", Message: "This application already has an environment with this name."}
	ErrPolicyNameTaken      = ConflictError{Resource: "policy", Field: "/name", Message: "A policy with this name already exists."}
	ErrUserEmailTaken       = ConflictError{Resource: "user", Field: "/email", Message: "A user with this email already exists."}
)
