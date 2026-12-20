package control_test

import (
	"errors"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
)

func at(value string) *time.Time {
	parsed, err := time.Parse(time.RFC3339, value)
	if err != nil {
		panic(err)
	}
	return &parsed
}

func fieldOf(t *testing.T, err error) control.FieldError {
	t.Helper()
	var validation control.ValidationError
	if !errors.As(err, &validation) || len(validation.Fields) != 1 {
		t.Fatalf("expected one field error, got %v", err)
	}
	return validation.Fields[0]
}

func TestOverviewWindowDefaultsToTheLastDayByHour(t *testing.T) {
	now := time.Date(2026, 3, 10, 10, 30, 0, 0, time.UTC)
	window, err := control.ResolveOverviewWindow(nil, nil, "", now)
	if err != nil {
		t.Fatal(err)
	}
	want := control.AnalyticsWindow{
		From:   time.Date(2026, 3, 9, 10, 0, 0, 0, time.UTC),
		To:     time.Date(2026, 3, 10, 11, 0, 0, 0, time.UTC),
		Bucket: control.BucketHour,
	}
	if window != want {
		t.Fatalf("want %+v, got %+v", want, window)
	}
	if got := window.Previous(); got.From != want.From.Add(-25*time.Hour) || got.To != want.From {
		t.Fatalf("the previous window has the same length and ends where this one starts: %+v", got)
	}
}

func TestOverviewWindowEndsAlignToTheBucketInUTC(t *testing.T) {
	// Instants given in another zone are read as the instants they are.
	for _, tc := range []struct {
		name       string
		from, to   string
		bucket     control.TimeBucket
		wantFrom   string
		wantTo     string
		wantCounts int
	}{
		{"hour floors from and ceils to", "2026-03-10T10:59:59Z", "2026-03-10T12:00:01Z", control.BucketHour, "2026-03-10T10:00:00Z", "2026-03-10T13:00:00Z", 3},
		{"aligned ends stay", "2026-03-10T10:00:00Z", "2026-03-10T12:00:00Z", control.BucketHour, "2026-03-10T10:00:00Z", "2026-03-10T12:00:00Z", 2},
		{"day buckets start at midnight UTC", "2026-03-10T08:00:00+09:00", "2026-03-12T00:00:01Z", control.BucketDay, "2026-03-09T00:00:00Z", "2026-03-13T00:00:00Z", 4},
		{"a zone offset is converted before flooring", "2026-03-10T00:30:00+01:00", "2026-03-10T03:00:00Z", control.BucketHour, "2026-03-09T23:00:00Z", "2026-03-10T03:00:00Z", 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			window, err := control.ResolveOverviewWindow(at(tc.from), at(tc.to), tc.bucket, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			if !window.From.Equal(*at(tc.wantFrom)) || !window.To.Equal(*at(tc.wantTo)) || window.Buckets() != tc.wantCounts {
				t.Fatalf("want %s to %s (%d buckets), got %+v", tc.wantFrom, tc.wantTo, tc.wantCounts, window)
			}
			if window.From.Location() != time.UTC {
				t.Fatalf("a window is in UTC, got %v", window.From.Location())
			}
		})
	}
}

func TestOverviewWindowHalfOpen(t *testing.T) {
	window, err := control.ResolveOverviewWindow(at("2026-03-10T10:00:00Z"), at("2026-03-10T12:00:00Z"), control.BucketHour, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if !window.Contains(*at("2026-03-10T10:00:00Z")) || !window.Contains(*at("2026-03-10T11:59:59Z")) || window.Contains(*at("2026-03-10T12:00:00Z")) || window.Contains(*at("2026-03-10T09:59:59Z")) {
		t.Fatalf("a window holds [from, to): %+v", window)
	}
}

func TestOverviewWindowRefusesTooManyBucketsAndBadRanges(t *testing.T) {
	now := time.Date(2026, 3, 10, 10, 30, 0, 0, time.UTC)
	for _, tc := range []struct {
		name     string
		from, to *time.Time
		bucket   control.TimeBucket
		path     string
		code     string
	}{
		{"745 hours", at("2026-02-06T23:00:00Z"), at("2026-03-10T00:00:00Z"), control.BucketHour, "/from", control.FieldOutOfRange},
		{"367 days", at("2025-03-08T00:00:00Z"), at("2026-03-10T00:00:00Z"), control.BucketDay, "/from", control.FieldOutOfRange},
		{"ceiling counts as a bucket", at("2026-02-06T23:30:00Z"), at("2026-03-10T00:00:00Z"), control.BucketHour, "/from", control.FieldOutOfRange},
		{"to equals from", at("2026-03-10T10:00:00Z"), at("2026-03-10T10:00:00Z"), control.BucketHour, "/to", control.FieldOutOfRange},
		{"to before from", at("2026-03-10T10:00:00Z"), at("2026-03-10T09:00:00Z"), control.BucketHour, "/to", control.FieldOutOfRange},
		{"unknown bucket", nil, nil, "week", "/bucket", control.FieldInvalidFormat},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := control.ResolveOverviewWindow(tc.from, tc.to, tc.bucket, now)
			if field := fieldOf(t, err); field.Path != tc.path || field.Code != tc.code {
				t.Fatalf("want %s %s, got %+v", tc.path, tc.code, field)
			}
		})
	}
	// The limits themselves are served.
	if _, err := control.ResolveOverviewWindow(at("2026-02-07T00:00:00Z"), at("2026-03-10T00:00:00Z"), control.BucketHour, now); err != nil {
		t.Fatalf("744 hourly buckets: %v", err)
	}
	if _, err := control.ResolveOverviewWindow(at("2025-03-09T00:00:00Z"), at("2026-03-10T00:00:00Z"), control.BucketDay, now); err != nil {
		t.Fatalf("366 daily buckets: %v", err)
	}
}

func TestObservabilityWindowIsNotAligned(t *testing.T) {
	now := time.Date(2026, 3, 10, 10, 30, 15, 0, time.UTC)
	window, err := control.ResolveObservabilityWindow(nil, nil, now)
	if err != nil || !window.To.Equal(now) || !window.From.Equal(now.Add(-24*time.Hour)) {
		t.Fatalf("default window: %+v %v", window, err)
	}
	if _, err := control.ResolveObservabilityWindow(at("2026-03-10T10:00:00Z"), at("2026-03-10T10:00:00Z"), now); fieldOf(t, err).Path != "/to" {
		t.Fatalf("an empty range is refused: %v", err)
	}
}

func TestSeverityAndActionClassesCountWhatTheyDoNotKnowAsUnknown(t *testing.T) {
	var severities control.SeverityCounts
	for _, severity := range []string{"critical", " HIGH ", "medium", "low", "info", "", "catastrophic"} {
		severities.Add(severity, 1)
	}
	if want := (control.SeverityCounts{Critical: 1, High: 1, Medium: 1, Low: 1, Info: 1, Unknown: 2}); severities != want {
		t.Fatalf("want %+v, got %+v", want, severities)
	}
	var attacks control.AttackCounts
	for _, action := range []string{"block", "BLOCKED", "log", "logged", "", "ignore", "teleport"} {
		attacks.Add(action, 1)
	}
	if want := (control.AttackCounts{Total: 7, Blocked: 2, Logged: 2, Unknown: 3}); attacks != want {
		t.Fatalf("want %+v, got %+v", want, attacks)
	}
}

func TestNormalizeEventSeverityFoldsHistoricalSpellings(t *testing.T) {
	for severity, want := range map[string]string{
		"critical": "critical", "fatal": "critical", " FATAL\t": "critical",
		"high": "high", "error": "high", "Error": "high",
		"medium": "medium", "warning": "medium", "warn": "medium",
		"low": "low", "notice": "low",
		"info": "info", "debug": "info",
		"unknown": "unknown", "": "unknown", "catastrophic": "unknown",
	} {
		if got := control.NormalizeEventSeverity(severity); got != want {
			t.Errorf("%q: want %s, got %s", severity, want, got)
		}
	}
	var counts control.SeverityCounts
	for _, severity := range []string{"fatal", "error", "warning", "warn", "notice", "debug", "bogus"} {
		counts.Add(severity, 1)
	}
	if want := (control.SeverityCounts{Critical: 1, High: 1, Medium: 2, Low: 1, Info: 1, Unknown: 1}); counts != want {
		t.Fatalf("want %+v, got %+v", want, counts)
	}
}

func TestOverviewTallyRanksTopTenAndBreaksTiesByKey(t *testing.T) {
	window := control.AnalyticsWindow{From: *at("2026-03-10T00:00:00Z"), To: *at("2026-03-10T02:00:00Z"), Bucket: control.BucketHour}
	tally := control.NewOverviewTally(window)
	for i := range 12 {
		tally.AddHook(string(rune('a'+i)), 1)
	}
	tally.AddHook(" SQL ", 5)
	tally.AddHook("sql", 2)
	tally.AddHook("", 9)
	overview := tally.Overview()
	if len(overview.AttacksByHook) != 10 || overview.AttacksByHook[0] != (control.KeyCount{Key: "sql", Count: 7}) || overview.AttacksByHook[1].Key != "a" || overview.AttacksByHook[9].Key != "i" {
		t.Fatalf("top ten, merged by case and padding, ties by key: %+v", overview.AttacksByHook)
	}
	if overview.AttacksByAlgorithm == nil || overview.AttackTrend == nil || len(overview.AttackTrend) != 2 {
		t.Fatalf("rankings are never nil and the trend is zero-filled: %+v", overview)
	}
	// Attacks outside the window and its predecessor are ignored.
	tally.AddAttack(*at("2026-03-09T21:59:59Z"), "block", 1)
	tally.AddAttack(*at("2026-03-10T02:00:00Z"), "block", 1)
	if got := tally.Overview(); got.Attacks.Total != 0 || got.PreviousAttacks.Total != 0 {
		t.Fatalf("outside both windows: %+v", got)
	}
}

func TestSummarizeFleetCountsTheStatesOfTheViews(t *testing.T) {
	views := []control.AgentView{
		{Connectivity: control.AgentOnline, VersionStatus: control.VersionCurrent, PolicyStatus: control.PolicyInSync},
		{Connectivity: control.AgentOffline, VersionStatus: control.VersionOutdated, PolicyStatus: control.PolicyUnassigned},
		{Connectivity: control.AgentOnline, VersionStatus: control.VersionUnknown, PolicyStatus: control.PolicyUnknown},
		{Connectivity: control.AgentOnline, VersionStatus: control.VersionOutdated, PolicyStatus: control.PolicyDrift},
		{Connectivity: control.AgentOnline, VersionStatus: control.VersionCurrent, PolicyStatus: control.PolicyRefused},
	}
	if got, want := control.SummarizeFleet(views), (control.FleetHealth{Total: 5, Online: 4, Offline: 1, Outdated: 2, Drift: 2}); got != want {
		t.Fatalf("want %+v, got %+v", want, got)
	}
}

