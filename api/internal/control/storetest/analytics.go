package storetest

import (
	"reflect"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
)

// OverviewCounts runs one set of attacks, errors and recycle-bin events through
// a store's Overview and checks every figure of the window and of the window
// before it.
func OverviewCounts(t *testing.T, store control.Store, actorID string) {
	t.Helper()
	ctx := t.Context()
	app, err := store.CreateApplication(ctx, actorID, control.Application{Name: "Overview " + control.NewID("app")})
	if err != nil {
		t.Fatalf("create application: %v", err)
	}
	prod, err := store.CreateEnvironment(ctx, actorID, app.ID, control.Environment{Name: "prod", Kind: "production"})
	if err != nil {
		t.Fatalf("create environment: %v", err)
	}
	staging, err := store.CreateEnvironment(ctx, actorID, app.ID, control.Environment{Name: "staging", Kind: "staging"})
	if err != nil {
		t.Fatalf("create environment: %v", err)
	}

	from := time.Date(2026, 3, 10, 10, 0, 0, 0, time.UTC)
	window := control.AnalyticsWindow{From: from, To: from.Add(6 * time.Hour), Bucket: control.BucketHour}
	jst := time.FixedZone("JST", 9*3600)
	ingest := func(environmentID, eventType string, at time.Time, severity, hook, algorithm, action string) string {
		t.Helper()
		attributes := map[string]any{}
		if action != "" {
			attributes["action"] = action
		}
		event, err := store.IngestEvent(ctx, control.SecurityEvent{
			Type: eventType, ApplicationID: app.ID, EnvironmentID: environmentID, Severity: severity,
			Hook: hook, Algorithm: algorithm, Message: "m", Attributes: attributes, OccurredAt: at,
		})
		if err != nil {
			t.Fatalf("ingest %s: %v", eventType, err)
		}
		return event.ID
	}
	// In the window: the start is included, a millisecond before the next hour
	// is still that hour, and the same instant in another zone lands in the
	// same bucket.
	ingest(prod.ID, "attack", from, "critical", "sql", "SQL_USERINPUT", "block")
	ingest(prod.ID, "attack", from.Add(time.Hour-time.Millisecond), "HIGH", "sql", "sql_userinput", "log")
	ingest(prod.ID, "attack", from.Add(time.Hour).In(jst), "bogus", "command", "cmd_x", "")
	binned := ingest(prod.ID, "attack", from.Add(6*time.Hour-time.Second), "medium", "sql", "", "BLOCK")
	ingest(prod.ID, "error", from.Add(2*time.Hour), "low", "diagnostic", "hook_miss", "")
	ingest(prod.ID, "hook", from.Add(2*time.Hour), "high", "sql", "", "block")
	ingest(staging.ID, "attack", from.Add(2*time.Hour), "critical", "sql", "sql_userinput", "block")
	// Before the window, in the window before it.
	ingest(prod.ID, "attack", from.Add(-time.Second), "low", "sql", "", "log")
	ingest(prod.ID, "attack", from.Add(-5*time.Hour), "low", "sql", "", "block")
	// Outside both: the exclusive end, an error after it, and older than the previous window.
	ingest(prod.ID, "attack", window.To, "critical", "sql", "", "block")
	ingest(prod.ID, "error", window.To.Add(time.Hour), "low", "diagnostic", "hook_miss", "")
	ingest(prod.ID, "attack", from.Add(-6*time.Hour-time.Second), "critical", "sql", "", "block")
	// The recycle bin is not excluded from analytics.
	if _, err := store.SoftDeleteEvents(ctx, actorID, control.EventRecycleBinRequest{IDs: []string{binned}}); err != nil {
		t.Fatalf("soft delete: %v", err)
	}

	overview, err := store.Overview(ctx, control.OverviewQuery{ApplicationID: app.ID, EnvironmentID: prod.ID, Window: window})
	if err != nil {
		t.Fatalf("overview: %v", err)
	}
	if want := (control.AttackCounts{Total: 4, Blocked: 2, Logged: 1, Unknown: 1}); overview.Attacks != want {
		t.Errorf("attacks: want %+v, got %+v", want, overview.Attacks)
	}
	if want := (control.AttackCounts{Total: 2, Blocked: 1, Logged: 1}); overview.PreviousAttacks != want {
		t.Errorf("previous attacks: want %+v, got %+v", want, overview.PreviousAttacks)
	}
	wantTrend := make([]control.TrendPoint, 6)
	for i := range wantTrend {
		wantTrend[i].BucketStart = from.Add(time.Duration(i) * time.Hour)
	}
	wantTrend[0] = control.TrendPoint{BucketStart: from, Total: 2, Blocked: 1, Logged: 1}
	wantTrend[1].Total = 1
	wantTrend[5].Total, wantTrend[5].Blocked = 1, 1
	if !reflect.DeepEqual(overview.AttackTrend, wantTrend) {
		t.Errorf("trend: want %+v, got %+v", wantTrend, overview.AttackTrend)
	}
	if want := (control.SeverityCounts{Critical: 1, High: 1, Medium: 1, Unknown: 1}); overview.AttacksBySeverity != want {
		t.Errorf("severity: want %+v, got %+v", want, overview.AttacksBySeverity)
	}
	if want := []control.KeyCount{{Key: "sql", Count: 3}, {Key: "command", Count: 1}}; !reflect.DeepEqual(overview.AttacksByHook, want) {
		t.Errorf("hooks: want %+v, got %+v", want, overview.AttacksByHook)
	}
	if want := []control.KeyCount{{Key: control.CanonicalAlgorithm("sql_userinput"), Count: 2}, {Key: "cmd_x", Count: 1}}; !reflect.DeepEqual(overview.AttacksByAlgorithm, want) {
		t.Errorf("algorithms: want %+v, got %+v", want, overview.AttacksByAlgorithm)
	}
	if overview.Errors != 1 {
		t.Errorf("errors: want 1, got %d", overview.Errors)
	}
	if overview.Window != window {
		t.Errorf("window: want %+v, got %+v", window, overview.Window)
	}

	// Without the environment filter the staging attack counts too.
	whole, err := store.Overview(ctx, control.OverviewQuery{ApplicationID: app.ID, Window: window})
	if err != nil {
		t.Fatalf("overview of the application: %v", err)
	}
	if want := (control.AttackCounts{Total: 5, Blocked: 3, Logged: 1, Unknown: 1}); whole.Attacks != want {
		t.Errorf("application attacks: want %+v, got %+v", want, whole.Attacks)
	}

	// Scope narrows an unfiltered query, and an empty scope sees nothing.
	own, err := store.Overview(ctx, control.OverviewQuery{Scope: []string{app.ID}, Window: window})
	if err != nil {
		t.Fatalf("overview in scope: %v", err)
	}
	if own.Attacks != whole.Attacks {
		t.Errorf("scoped to the application: want %+v, got %+v", whole.Attacks, own.Attacks)
	}
	for _, scope := range [][]string{{"app_elsewhere"}, {}} {
		hidden, err := store.Overview(ctx, control.OverviewQuery{Scope: scope, ApplicationID: "", Window: window})
		if err != nil {
			t.Fatalf("overview in scope %v: %v", scope, err)
		}
		if hidden.Attacks.Total != 0 || hidden.PreviousAttacks.Total != 0 || hidden.Errors != 0 || len(hidden.AttacksByHook) != 0 {
			t.Errorf("scope %v leaked: %+v", scope, hidden)
		}
		if scope != nil && len(hidden.AttackTrend) != 6 {
			t.Errorf("scope %v: the trend stays zero-filled, got %+v", scope, hidden.AttackTrend)
		}
	}
}
