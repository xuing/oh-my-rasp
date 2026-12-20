package httpapi

import (
	"testing"
	"time"
)

func TestTheVersionOmitsWhatTheBuildDidNotRecord(t *testing.T) {
	t.Setenv("OHMYRASP_COMMIT", "")
	t.Setenv("OHMYRASP_BUILT_AT", "")
	if version := systemVersion(); version.Commit != nil || version.BuildTime != nil {
		t.Fatalf("an unrecorded commit and build time are reported as %v and %v, want both absent", version.Commit, version.BuildTime)
	}

	t.Setenv("OHMYRASP_BUILT_AT", "yesterday")
	if version := systemVersion(); version.BuildTime != nil {
		t.Fatalf("a build time that is not a time is reported as %v, want it absent", version.BuildTime)
	}

	t.Setenv("OHMYRASP_COMMIT", "abc123")
	t.Setenv("OHMYRASP_BUILT_AT", "2026-12-20T09:30:00+09:00")
	version := systemVersion()
	if version.Commit == nil || *version.Commit != "abc123" {
		t.Fatalf("commit = %v, want abc123", version.Commit)
	}
	if want := time.Date(2026, 12, 20, 0, 30, 0, 0, time.UTC); version.BuildTime == nil || !version.BuildTime.Equal(want) {
		t.Fatalf("build time = %v, want %v", version.BuildTime, want)
	}
}
