package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/declarative"
	"github.com/ohmyrasp/control-plane/internal/storage/migrations"
)

func TestContainerSourceDraftPostgresIntegration(t *testing.T) {
	dsn := os.Getenv("OHMYRASP_POSTGRES_TEST_DSN")
	if dsn == "" {
		t.Skip("set OHMYRASP_POSTGRES_TEST_DSN to run postgres integration tests")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := migrations.Apply(ctx, db, migrations.Postgres); err != nil {
		t.Fatal(err)
	}
	store := NewStore(db, time.Now).WithBootstrapAdmin("admin@ohmyrasp.local", "postgres-test-admin-password", "Default Admin")
	if err := store.EnsureSeedData(ctx); err != nil {
		t.Fatal(err)
	}
	_, admin, err := store.Login(ctx, "admin@ohmyrasp.local", "postgres-test-admin-password")
	if err != nil {
		t.Fatal(err)
	}
	app, err := store.CreateApplication(ctx, admin.ID, control.Application{Name: fmt.Sprintf("URI reports %d", time.Now().UnixNano())})
	if err != nil {
		t.Fatal(err)
	}
	p, err := store.CreatePolicy(ctx, admin.ID, control.PolicySet{ApplicationID: app.ID, Name: "Report routes"})
	if err != nil {
		t.Fatal(err)
	}
	rule := control.Rule{ID: "held_report", Type: "declarative", Name: "Hold report", Hook: "request", Action: "block", Severity: "high",
		When: []declarative.Predicate{{Field: "request.uri", Op: "equals", Value: "/reports/review-only"}}}
	for _, source := range []string{"", "container", "wrapper"} {
		rule.URISource = source
		p, err = store.AddPolicyVersion(ctx, admin.ID, p.ID, []control.Rule{rule})
		if err != nil {
			t.Fatal(err)
		}
	}
	sources := map[int]string{}
	for _, v := range p.Versions {
		sources[v.Version] = v.Rules[0].URISource
	}
	if sources[2] != "container" {
		t.Fatalf("stored source: %#v", sources)
	}
	roll := func(v int) error {
		_, err := store.RolloutPolicy(ctx, admin.ID, p.ID, control.PolicyRollout{Version: v, ApplicationID: app.ID, CanaryPercent: 100})
		return err
	}
	if err := roll(1); err != nil {
		t.Fatal(err)
	}
	if err := roll(2); !errors.Is(err, control.ErrInvalid) {
		t.Fatalf("unverified rollout: %v", err)
	}
	if err := roll(3); err != nil {
		t.Fatal(err)
	}
	if _, err := store.RollbackPolicy(ctx, admin.ID, p.ID); !errors.Is(err, control.ErrInvalid) {
		t.Fatalf("unverified rollback: %v", err)
	}
	var active int
	if err := db.QueryRowContext(ctx, "SELECT policy_version FROM applications WHERE id=$1", app.ID).Scan(&active); err != nil || active != 3 {
		t.Fatalf("active assignment %d, err %v", active, err)
	}
}
