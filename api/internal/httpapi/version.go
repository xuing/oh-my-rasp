package httpapi

import (
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/ohmyrasp/control-plane/internal/generated"
)

// systemVersion reports what the build recorded. A commit or build time the build did not record, or recorded in a
// form that is not a time, is absent rather than an empty or unreadable value.
func systemVersion() generated.SystemVersion {
	version := generated.SystemVersion{
		Component: "ohmyrasp-control-api",
		Version:   envOrDefault("OHMYRASP_VERSION", "dev"),
		GoVersion: runtime.Version(),
	}
	if commit := strings.TrimSpace(os.Getenv("OHMYRASP_COMMIT")); commit != "" {
		version.Commit = &commit
	}
	if builtAt, err := time.Parse(time.RFC3339, strings.TrimSpace(os.Getenv("OHMYRASP_BUILT_AT"))); err == nil {
		builtAt = builtAt.UTC()
		version.BuildTime = &builtAt
	}
	return version
}

func envOrDefault(key string, fallback string) string {
	value := strings.TrimSpace(os.Getenv(key))
	if value == "" {
		return fallback
	}
	return value
}
