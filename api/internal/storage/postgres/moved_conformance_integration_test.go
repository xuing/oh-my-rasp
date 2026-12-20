package postgres

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
)

// The bootstrap administrator's password and every created user's are stored
// as bcrypt hashes: the stored value is not the password, and presenting it as
// the password does not sign in.
func TestPostgresStoresPasswordsAsHashes(t *testing.T) {
	store, admin := openScratchStore(t)
	ctx := t.Context()
	analyst, err := store.CreateUser(admin.In(ctx), control.NewUser{
		Email: "analyst@example.test", Name: "Analyst", Password: "change-me-analyst",
		Roles: []control.Role{control.RoleViewer}, Access: control.UserAccess{Mode: control.AccessAll},
	})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	if analyst.PasswordHash != "" {
		t.Fatalf("a created user is returned without its hash: %#v", analyst)
	}
	for email, password := range map[string]string{"admin@ohmyrasp.local": integrationAdminPassword, analyst.Email: "change-me-analyst"} {
		var stored string
		if err := store.db.QueryRowContext(ctx, `SELECT password_hash FROM users WHERE email = $1`, email).Scan(&stored); err != nil {
			t.Fatalf("read the stored hash of %s: %v", email, err)
		}
		if stored == password || !strings.HasPrefix(stored, "$2") {
			t.Fatalf("%s: expected a bcrypt hash, got %q", email, stored)
		}
		if _, _, err := store.Login(ctx, email, password); err != nil {
			t.Fatalf("%s signs in with the password: %v", email, err)
		}
		if _, _, err := store.Login(ctx, email, stored); !errors.Is(err, control.ErrInvalidCredentials) {
			t.Fatalf("%s: the stored hash must not sign in as the password, got %v", email, err)
		}
	}
}

// The bootstrap administrator's email is stored as its account key, trimmed
// and lower-cased, even at the longest length an account email may have.
func TestPostgresBootstrapAdministratorIsStoredByItsAccountKey(t *testing.T) {
	longest := strings.Repeat("a", control.MaxAccountEmailLength-len("@example.test")) + "@example.test"
	store := must(NewStore(openScratchDB(t), time.Now).WithBootstrapAdmin(" "+strings.ToUpper(longest)+" ", integrationAdminPassword, "Admin"))
	if err := store.EnsureSeedData(t.Context()); err != nil {
		t.Fatalf("seed: %v", err)
	}
	if _, admin, err := store.Login(t.Context(), longest, integrationAdminPassword); err != nil || admin.Email != longest {
		t.Fatalf("expected the administrator stored as %q, got %q, %v", longest, admin.Email, err)
	}
}
