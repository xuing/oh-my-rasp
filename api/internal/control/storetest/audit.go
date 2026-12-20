package storetest

import (
	"testing"

	"github.com/ohmyrasp/control-plane/internal/control"
)

// AuditLogs is every entry the filter matches, newest first, read page by page
// as a client reads the log.
func AuditLogs(t *testing.T, store control.Store, filter control.AuditFilter) []control.AuditLog {
	t.Helper()
	var logs []control.AuditLog
	var after *control.AuditCursor
	for {
		page, err := store.ListAuditLogs(t.Context(), filter, after, control.MaxAuditPageSize)
		if err != nil {
			t.Fatalf("audit: %v", err)
		}
		logs = append(logs, page.Items...)
		if page.Next == nil {
			return logs
		}
		after = page.Next
	}
}
