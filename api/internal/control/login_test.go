package control

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

func TestDummyPasswordHashCostsWhatARealHashCosts(t *testing.T) {
	cost, err := bcrypt.Cost([]byte(DummyPasswordHash))
	if err != nil || cost != bcrypt.DefaultCost {
		t.Fatalf("dummy hash must parse at cost %d, got %d (%v)", bcrypt.DefaultCost, cost, err)
	}
	if err := bcrypt.CompareHashAndPassword([]byte(DummyPasswordHash), []byte("guess")); !errors.Is(err, bcrypt.ErrMismatchedHashAndPassword) {
		t.Fatalf("comparing against the dummy hash must do the full work and mismatch, got %v", err)
	}
}

// A sign-in looks an account up only for an email that can name one, and
// compares exactly one password whatever the email: the account's hash, or
// the dummy hash when there is no account to compare against.
func TestSignInComparesOnePasswordAndLooksUpOnlyEmailsThatNameAnAccount(t *testing.T) {
	account := User{ID: "usr_signin", Email: "signin@example.test", PasswordHash: "account-hash"}
	for _, tc := range []struct {
		email   string
		lookups []string
		hash    string
		err     error
	}{
		{"signin@example.test", []string{"signin@example.test"}, "account-hash", nil},
		{" signin@example.test\r\n", []string{"signin@example.test"}, "account-hash", nil},
		{"unknown@example.test", []string{"unknown@example.test"}, DummyPasswordHash, ErrInvalidCredentials},
		{"signin@example.test\x00", nil, DummyPasswordHash, ErrInvalidCredentials},
		{"signin@example.test\x1b", nil, DummyPasswordHash, ErrInvalidCredentials},
		{"sign\nin@example.test", nil, DummyPasswordHash, ErrInvalidCredentials},
		{"signin@example.test\ufffd", nil, DummyPasswordHash, ErrInvalidCredentials},
		{"signin@example.test\xff", nil, DummyPasswordHash, ErrInvalidCredentials},
		{"SignIn@Example.TEST", []string{"signin@example.test"}, "account-hash", nil},
		{"S\u0130GNIN@EXAMPLE.TEST", []string{"signin@example.test"}, "account-hash", nil},
		{"Alice <signin@example.test>", []string{"alice <signin@example.test>"}, DummyPasswordHash, ErrInvalidCredentials},
		{"not an email", nil, DummyPasswordHash, ErrInvalidCredentials},
		{" \t\n", nil, DummyPasswordHash, ErrInvalidCredentials},
		{strings.Repeat("s", MaxAccountEmailLength-len("@example.test")+1) + "@example.test", nil, DummyPasswordHash, ErrInvalidCredentials},
	} {
		var lookups, hashes []string
		_, err := SignIn(tc.email, "right", func(hash string, password string) bool {
			hashes = append(hashes, hash)
			return hash == account.PasswordHash && password == "right"
		}, func(email string) (User, bool, error) {
			lookups = append(lookups, email)
			return account, email == account.Email, nil
		})
		if err != tc.err || !slices.Equal(lookups, tc.lookups) || !slices.Equal(hashes, []string{tc.hash}) {
			t.Errorf("sign-in with %q: expected %v after looking up %q and comparing [%s], got %v after looking up %q and comparing %q", tc.email, tc.err, tc.lookups, tc.hash, err, lookups, hashes)
		}
	}
}

func TestLoginEmailTrimsWhitespaceAndRefusesWhatNamesNoAccount(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want string
		ok   bool
	}{
		{"analyst@example.test", "analyst@example.test", true},
		{" analyst@example.test\n", "analyst@example.test", true},
		{"\tanalyst@example.test\r\n", "analyst@example.test", true},
		{"\u00a0analyst@example.test\u2028", "analyst@example.test", true},
		{"analyst@example.test\x00", "", false},
		{"\x00analyst@example.test", "", false},
		{"analyst@example.test\x1b", "", false},
		{"\x7fanalyst@example.test", "", false},
		{"ana\nlyst@example.test", "", false},
		{"ana\u0085lyst@example.test", "", false},
		{"analyst@example.test\ufffd", "", false},
		{"analyst@example.test\xff", "", false},
		{"Analyst@Example.TEST", "analyst@example.test", true},
		{"analyst.example.test", "", false},
		{"", "", false},
		{strings.Repeat("a", MaxAccountEmailLength-len("@example.test")) + "@example.test", strings.Repeat("a", MaxAccountEmailLength-len("@example.test")) + "@example.test", true},
		{" " + strings.Repeat("a", MaxAccountEmailLength-len("@example.test")) + "@example.test\n", strings.Repeat("a", MaxAccountEmailLength-len("@example.test")) + "@example.test", true},
		{strings.Repeat("a", MaxAccountEmailLength-len("@example.test")+1) + "@example.test", "", false},
	} {
		email, ok := LoginEmail(tc.raw)
		if ok != tc.ok || (ok && email != tc.want) {
			t.Errorf("LoginEmail(%q) = %q, %v; want %q, %v", tc.raw, email, ok, tc.want, tc.ok)
		}
	}
}

