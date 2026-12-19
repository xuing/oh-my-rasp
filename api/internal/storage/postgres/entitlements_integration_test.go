package postgres

import (
	"database/sql"
	"errors"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/storage/migrations"
)

func TestPostgresApplicationEntitlementLifecycle(t *testing.T) {
	dsn := os.Getenv("OHMYRASP_POSTGRES_TEST_DSN")
	if dsn == "" {
		t.Skip("set OHMYRASP_POSTGRES_TEST_DSN")
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := t.Context()
	if err := migrations.Apply(ctx, db, migrations.Postgres); err != nil {
		t.Fatal(err)
	}
	store := must(NewStore(db, time.Now).WithBootstrapAdmin("admin@ohmyrasp.local", "postgres-test-admin-password", "Default Admin"))
	if err := store.EnsureSeedData(ctx); err != nil {
		t.Fatal(err)
	}
	session, _, err := store.Login(ctx, "admin@ohmyrasp.local", "postgres-test-admin-password")
	if err != nil {
		t.Fatal(err)
	}
	suffix := control.NewID("scope")
	var ids []string
	for _, name := range []string{"a", "b"} {
		app, err := store.CreateApplication(ctx, session.UserID, control.Application{Name: name + suffix})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, app.ID)
	}
	operator := control.User{Name: "Scoped operator", Email: suffix + "@example.test", Roles: []control.Role{control.RoleSecurityEngineer}, AllowedApplicationIDs: ids}
	created, err := store.CreateUser(ctx, session.UserID, operator, "scope-example")
	if err != nil {
		t.Fatal(err)
	}
	scoped, _, err := store.Login(ctx, created.Email, "scope-example")
	if err != nil {
		t.Fatal(err)
	}
	check := func(want []string) {
		t.Helper()
		current, err := store.UserForToken(ctx, scoped.Token)
		if err != nil {
			t.Fatal(err)
		}
		ordered := slices.Sorted(slices.Values(want))
		if !slices.Equal(current.AllowedApplicationIDs, ordered) || (want == nil) != (current.AllowedApplicationIDs == nil) {
			t.Fatalf("scope %v want %v", current.AllowedApplicationIDs, want)
		}
	}
	check(ids)
	operator.AllowedApplicationIDs = []string{ids[1], "missing"}
	if _, err = store.UpdateUser(ctx, session.UserID, created.ID, operator); !errors.Is(err, control.ErrInvalid) {
		t.Fatal(err)
	}
	check(ids)
	operator.AllowedApplicationIDs = []string{ids[1]}
	if _, err = store.UpdateUser(ctx, session.UserID, created.ID, operator); err != nil {
		t.Fatal(err)
	}
	check(ids[1:])
	operator.AllowedApplicationIDs = nil
	if _, err = store.UpdateUser(ctx, session.UserID, created.ID, operator); err != nil {
		t.Fatal(err)
	}
	check(ids[1:])
	if _, err = db.ExecContext(ctx, "DELETE FROM applications WHERE id=$1", ids[1]); err != nil {
		t.Fatal(err)
	}
	check([]string{})
	operator.AllowedApplicationIDs = []string{}
	if _, err = store.UpdateUser(ctx, session.UserID, created.ID, operator); err != nil {
		t.Fatal(err)
	}
	check(nil)
}
