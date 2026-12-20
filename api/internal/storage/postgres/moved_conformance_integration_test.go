package postgres

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/control/storetest"
)

func TestPostgresStoreAlertRulesFireOnlyForTheirApplication(t *testing.T) {
	store, admin := openScratchStore(t)
	storetest.AlertRulesFireOnlyForTheirApplication(t, store, admin.UserID)
}

// The bootstrap administrator's password and every created user's are stored
// as bcrypt hashes: the stored value is not the password, and presenting it as
// the password does not sign in.
func TestPostgresStoresPasswordsAsHashes(t *testing.T) {
	store, admin := openScratchStore(t)
	ctx := t.Context()
	analyst, err := store.CreateUser(ctx, admin, control.NewUser{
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

// Beginning a send checks that the delivery may still be sent rather than
// trusting that whatever made it unsendable also cancelled it: each case
// changes the database directly, so the refusal cannot depend on the writers
// that normally cancel. A rule whose application is gone is
// TestPostgresDeliveryOfARuleWhoseApplicationWasDeletedIsNotSent.
func TestPostgresDispatchRefusesAnUnsendableClaimLeftQueued(t *testing.T) {
	for name, unsendable := range map[string]func(rule control.AlertRule, f postgresAlertFixture) (string, string){
		"the rule's activation ended": func(rule control.AlertRule, _ postgresAlertFixture) (string, string) {
			return `UPDATE alert_rules SET activation = activation + 1 WHERE id = $1`, rule.ID
		},
		"the delivery's application is gone": func(_ control.AlertRule, f postgresAlertFixture) (string, string) {
			return `UPDATE applications SET deleted_at = now() WHERE id = $1`, f.app.ID
		},
	} {
		t.Run(name, func(t *testing.T) {
			store, admin := openScratchStore(t)
			ctx := t.Context()
			f := newPostgresAlertFixture(t, store, admin.UserID)
			// A rule of every application, so only the delivery's own
			// application decides the second case.
			rule, err := store.CreateAlertRule(ctx, admin.UserID, control.AlertRule{Name: "Everywhere", Enabled: true, EventType: "attack", Severity: "high", Target: "https://hooks.example.test/x"})
			if err != nil {
				t.Fatal(err)
			}
			f.ingest()
			claimed := claimOne(t, store, "worker-a")
			statement, id := unsendable(rule, f)
			if _, err := store.db.ExecContext(ctx, statement, id); err != nil {
				t.Fatal(err)
			}
			if err := store.BeginAlertDispatch(ctx, "worker-a", claimed, time.Minute); !errors.Is(err, control.ErrLeaseLost) {
				t.Fatalf("the send must be refused, got %v", err)
			}
			if got := queryLines(t, store.db, `SELECT status, claimed_by IS NULL FROM alert_deliveries WHERE id = $1`, claimed); !slices.Equal(got, []string{"cancelled true"}) {
				t.Fatalf("the refused delivery is cancelled and unclaimed: %q", got)
			}
		})
	}
}
