package storetest

import (
	"errors"
	"slices"
	"testing"

	"github.com/ohmyrasp/control-plane/internal/control"
)

// AccountEmailsHoldNoControlCharacters checks that a user's email is refused
// at /email when it holds a control character or U+FFFD, or bytes that are
// not UTF-8, which read as U+FFFD.
func AccountEmailsHoldNoControlCharacters(t *testing.T, store control.Store, actorID string) {
	t.Helper()
	for _, email := range []string{"a\x00b@example.test", "a\x1bb@example.test", "a\nb@example.test", "a\ufffdb@example.test", "a\xffb@example.test"} {
		_, err := store.CreateUser(t.Context(), actorID, control.User{Name: "Refused", Email: email, Roles: []control.Role{control.RoleViewer}}, "refused-password")
		var validation control.ValidationError
		if !errors.As(err, &validation) || !slices.ContainsFunc(validation.Fields, func(f control.FieldError) bool {
			return f.Path == "/email" && f.Code == control.FieldInvalidFormat
		}) {
			t.Errorf("create user with email %q: expected an invalid_format error at /email, got %v", email, err)
		}
	}
}
