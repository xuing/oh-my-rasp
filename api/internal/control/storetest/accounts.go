package storetest

import (
	"errors"
	"slices"
	"sync"
	"testing"

	"github.com/ohmyrasp/control-plane/internal/control"
	"golang.org/x/crypto/bcrypt"
)

// PasswordChecks is a control.PasswordCheck that records the hash each
// comparison is against, and compares with bcrypt.
type PasswordChecks struct {
	mu     sync.Mutex
	hashes []string
}

func (c *PasswordChecks) Check(hash string, password string) bool {
	c.mu.Lock()
	c.hashes = append(c.hashes, hash)
	c.mu.Unlock()
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) == nil
}

// Take returns the hashes compared since the last Take.
func (c *PasswordChecks) Take() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	hashes := c.hashes
	c.hashes = nil
	return hashes
}

// MalformedSignInEmails checks that an email holding a control character or
// U+FFFD, even around a real account's email and with its password, answers
// ErrInvalidCredentials after exactly one password comparison, against
// DummyPasswordHash, as an unknown email does, so neither the answer nor the
// work tells them apart. Surrounding whitespace is trimmed, so a pasted
// trailing newline still signs in. store compares passwords with checks.
func MalformedSignInEmails(t *testing.T, store control.Store, checks *PasswordChecks, actorID string) {
	t.Helper()
	ctx := t.Context()
	password := "malformed-password"
	user, err := store.CreateUser(ctx, actorID, control.User{
		Name: "Malformed", Email: control.NewID("malformed") + "@example.test", Roles: []control.Role{control.RoleViewer},
	}, password)
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	for _, email := range []string{user.Email + "\n", " \t" + user.Email + "\r\n"} {
		_, _, err := store.Login(ctx, email, password)
		if hashes := checks.Take(); err != nil || len(hashes) != 1 || hashes[0] == control.DummyPasswordHash {
			t.Errorf("sign-in with %q must trim the whitespace and compare the account's password once, got %v after comparing %d hashes", email, err, len(hashes))
		}
	}
	for _, email := range []string{
		"unknown-" + user.Email,
		"\x00" + user.Email,
		user.Email + "\x00",
		user.Email + "\x1b",
		"\x7f" + user.Email,
		user.Email[:3] + "\n" + user.Email[3:],
		user.Email + "\ufffd",
		user.Email + "\xff",
		"",
	} {
		_, _, err := store.Login(ctx, email, password)
		if hashes := checks.Take(); !errors.Is(err, control.ErrInvalidCredentials) || !slices.Equal(hashes, []string{control.DummyPasswordHash}) {
			t.Errorf("sign-in with %q: expected ErrInvalidCredentials after one comparison against the dummy hash, got %v after comparing %q", email, err, hashes)
		}
	}
}

// AccountEmailsHoldNoControlCharacters checks that a user's email is refused
// at /email when it holds a control character or U+FFFD, or bytes that are
// not UTF-8, which read as U+FFFD, wherever it holds one: a line break at
// either end is refused, not trimmed away.
func AccountEmailsHoldNoControlCharacters(t *testing.T, store control.Store, actorID string) {
	t.Helper()
	for _, email := range []string{"a\x00b@example.test", "a\x1bb@example.test", "a\nb@example.test", "a\ufffdb@example.test", "a\xffb@example.test", "ab@example.test\n", "\tab@example.test", "ab@example.test\r\n"} {
		_, err := store.CreateUser(t.Context(), actorID, control.User{Name: "Refused", Email: email, Roles: []control.Role{control.RoleViewer}}, "refused-password")
		var validation control.ValidationError
		if !errors.As(err, &validation) || !slices.ContainsFunc(validation.Fields, func(f control.FieldError) bool {
			return f.Path == "/email" && f.Code == control.FieldInvalidFormat
		}) {
			t.Errorf("create user with email %q: expected an invalid_format error at /email, got %v", email, err)
		}
	}
}
