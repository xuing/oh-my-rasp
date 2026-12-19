package control

import (
	"errors"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

func newLoginTestStore(t *testing.T) (*MemoryStore, User) {
	t.Helper()
	store := NewMemoryStoreWithSeed(time.Now, MemorySeed{AdminEmail: "admin@example.test", AdminPassword: "admin-password", AdminName: "Admin"})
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
