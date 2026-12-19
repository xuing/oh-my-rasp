package storetest

import (
	"errors"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
	"golang.org/x/crypto/bcrypt"
)

// MalformedSignInEmails checks that an email holding a control character or
// U+FFFD, even around a real account's email and with its password, answers
// ErrInvalidCredentials only after a full password comparison, so neither the
// answer nor its timing tells it from an unknown email. Surrounding
// whitespace is trimmed, so a pasted trailing newline still signs in.
func MalformedSignInEmails(t *testing.T, store control.Store, actorID string) {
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
		if _, _, err := store.Login(ctx, email, password); err != nil {
			t.Errorf("sign-in with %q must trim the whitespace and succeed, got %v", email, err)
		}
	}
	for _, email := range []string{
		"\x00" + user.Email,
		user.Email + "\x00",
		user.Email + "\x1b",
		"\x7f" + user.Email,
		user.Email[:3] + "\n" + user.Email[3:],
		user.Email + "\ufffd",
		user.Email + "\xff",
		"",
	} {
		RequirePasswordCompared(t, "sign-in with "+strconv.Quote(email), func() {
			if _, _, err := store.Login(ctx, email, password); !errors.Is(err, control.ErrInvalidCredentials) {
				t.Errorf("sign-in with %q: expected ErrInvalidCredentials, got %v", email, err)
			}
		})
	}
}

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

var (
	comparisonFloorOnce sync.Once
	comparisonFloor     time.Duration
)

// RequirePasswordCompared fails the test when run returns sooner than a
// bcrypt comparison at the default cost can, that is, when it answered
// without comparing a password. The floor is half the fastest of three
// comparisons against the dummy hash: load only slows run down, so the check
// cannot fail because the machine is busy.
func RequirePasswordCompared(t *testing.T, what string, run func()) {
	t.Helper()
	comparisonFloorOnce.Do(func() {
		comparisonFloor = time.Hour
		for range 3 {
			start := time.Now()
			_ = bcrypt.CompareHashAndPassword([]byte(control.DummyPasswordHash), []byte("calibration"))
			comparisonFloor = min(comparisonFloor, time.Since(start)/2)
		}
	})
	start := time.Now()
	run()
	if took := time.Since(start); took < comparisonFloor {
		t.Errorf("%s took %v, less than a password comparison (%v): it answered without comparing one", what, took, comparisonFloor)
	}
}
