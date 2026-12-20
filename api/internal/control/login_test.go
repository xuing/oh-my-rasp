package control

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

func newLoginTestStore(t *testing.T) (*MemoryStore, User) {
	t.Helper()
	store := must(NewMemoryStoreWithSeed(time.Now, MemorySeed{AdminEmail: "admin@example.test", AdminPassword: "admin-password", AdminName: "Admin"}))
	user, err := store.CreateUser(t.Context(), adminActor(t, store), NewUser{Name: "Analyst", Email: "analyst@example.test", Password: "analyst-password", Roles: []Role{RoleViewer}, Access: UserAccess{Mode: AccessAll}})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	return store, user
}

// adminActor signs the seeded administrator in.
func adminActor(t *testing.T, store *MemoryStore) Actor {
	t.Helper()
	session, _, err := store.Login(t.Context(), "admin@example.test", "admin-password")
	if err != nil {
		t.Fatalf("sign in the administrator: %v", err)
	}
	return Actor{UserID: session.UserID, SessionToken: session.Token}
}

func disableMemoryUser(t *testing.T, store *MemoryStore, user User) {
	t.Helper()
	disabled := true
	if _, err := store.UpdateUser(t.Context(), adminActor(t, store), user.ID, UserPatch{Disabled: &disabled}); err != nil {
		t.Fatalf("disable user: %v", err)
	}
}

func TestMemoryLoginAnswersEveryBadCredentialAlike(t *testing.T) {
	store, analyst := newLoginTestStore(t)
	ctx := t.Context()
	if _, _, err := store.Login(ctx, " Analyst@Example.test ", "analyst-password"); err != nil {
		t.Fatalf("valid sign-in failed: %v", err)
	}
	disableMemoryUser(t, store, analyst)
	for _, tc := range []struct{ name, email, password string }{
		{"unknown email", "nobody@example.test", "analyst-password"},
		{"wrong password", "admin@example.test", "not-the-password"},
		{"disabled user", "analyst@example.test", "analyst-password"},
	} {
		if _, _, err := store.Login(ctx, tc.email, tc.password); err != ErrInvalidCredentials {
			t.Errorf("%s: expected ErrInvalidCredentials, got %v", tc.name, err)
		}
	}
}

func TestMemorySessionIssueRechecksTheVerifiedUser(t *testing.T) {
	store, analyst := newLoginTestStore(t)
	verified := store.users[analyst.ID]

	changed := verified
	hash, err := hashMemoryPassword("a-new-password")
	if err != nil {
		t.Fatal(err)
	}
	changed.PasswordHash = hash
	store.users[analyst.ID] = changed
	if _, _, err := store.issueSession(verified); err != ErrInvalidCredentials {
		t.Fatalf("a password changed after the check must win, got %v", err)
	}

	store.users[analyst.ID] = verified
	disableMemoryUser(t, store, analyst)
	if _, _, err := store.issueSession(verified); err != ErrInvalidCredentials {
		t.Fatalf("a disable after the check must win, got %v", err)
	}
	for _, session := range store.sessions {
		if session.UserID == analyst.ID {
			t.Fatal("no session may exist for the user")
		}
	}
}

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

// The memory store's bootstrap administrator is held to the invariant of
// every account email, in the constructor itself: an email no account can
// have builds no store, and a valid one is stored as its account key.
func TestMemoryStoreSeedsOnlyAnAdministratorAnAccountCanBe(t *testing.T) {
	longest := strings.Repeat("a", MaxAccountEmailLength-len("@example.test")) + "@example.test"
	for _, email := range []string{"a" + longest, "admin@example.test\n", "admin.example.test"} {
		if _, err := NewMemoryStoreWithSeed(time.Now, MemorySeed{AdminEmail: email, AdminPassword: "admin-password"}); err == nil {
			t.Errorf("seed with administrator email %q: expected an error", email)
		}
	}
	store, err := NewMemoryStoreWithSeed(time.Now, MemorySeed{AdminEmail: " " + strings.ToUpper(longest) + " ", AdminPassword: "admin-password"})
	if err != nil {
		t.Fatalf("seed with the longest administrator email: %v", err)
	}
	if _, admin, err := store.Login(t.Context(), longest, "admin-password"); err != nil || admin.Email != longest {
		t.Fatalf("expected the administrator stored as %q, got %q, %v", longest, admin.Email, err)
	}
}
