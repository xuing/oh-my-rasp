package control

import (
	"fmt"
	"time"
)

// DeleteUserForTest removes a user without touching anything that names them,
// as deleting the account row would.
func (s *MemoryStore) DeleteUserForTest(userID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.users, userID)
}

// FillAuditLogsForTest appends n entries of one action to the audit log, one
// per second counting back from now, the way a long history sits there, and
// returns the resource of the newest.
func (s *MemoryStore) FillAuditLogsForTest(n int, action string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now().UTC().Truncate(time.Microsecond)
	for i := range n {
		s.auditLogs = append(s.auditLogs, AuditLog{
			ID: fmt.Sprintf("aud_fill_%09d", i), Actor: RecordedActor{Kind: ActorSystem}, Action: action,
			Resource: fmt.Sprintf("fill-%09d", n-1-i), Details: map[string]any{"i": float64(i)},
			CreatedAt: now.Add(-time.Duration(n-1-i) * time.Second),
		})
	}
	return "fill-000000000"
}
