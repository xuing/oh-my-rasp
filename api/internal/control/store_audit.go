package control

import (
	"context"
	"encoding/json"
	"iter"
	"slices"
	"time"
)

// auditStore is the memory store's audit log, in the order entries were
// recorded.
type auditStore struct {
	auditLogs []AuditLog
}

// audit records what actorID did, naming the actor as the account is now:
// the log keeps that name and email whatever happens to the account. An empty
// actor is the system. The caller holds the write lock.
func (s *MemoryStore) audit(actorID string, action string, resource string, details map[string]any) {
	actor := RecordedActor{Kind: ActorSystem}
	if actorID != "" {
		actor = UserActor(actorID, "", "")
		if user, ok := s.users[actorID]; ok {
			actor = UserActor(user.ID, user.Email, user.Name)
		}
	}
	s.auditLogs = append(s.auditLogs, AuditLog{
		ID:        newID("aud"),
		Actor:     actor,
		Action:    action,
		Resource:  resource,
		Details:   storedAuditDetails(details),
		CreatedAt: s.now().UTC().Truncate(time.Microsecond),
	})
}

// storedAuditDetails is details as a database that keeps them as JSON would
// return them, so both stores answer with the same types, and the log shares
// nothing with the caller's map.
func storedAuditDetails(details map[string]any) map[string]any {
	stored := map[string]any{}
	if len(details) == 0 {
		return stored
	}
	body, err := json.Marshal(details)
	if err != nil {
		return stored
	}
	_ = json.Unmarshal(body, &stored)
	return stored
}

func cloneAuditLog(entry AuditLog) AuditLog {
	entry.Details = storedAuditDetails(entry.Details)
	return entry
}

func (s *MemoryStore) RecordAuditLog(_ context.Context, actorID string, action string, resource string, details map[string]any) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.audit(actorID, action, resource, details)
	return nil
}

// matchingAuditLogs is the entries f selects after the cursor, newest first,
// at most limit of them.
func (s *MemoryStore) matchingAuditLogs(f AuditFilter, after *AuditCursor, limit int) []AuditLog {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var matching []AuditLog
	for _, entry := range s.auditLogs {
		if f.Matches(entry) && (after == nil || after.Precedes(entry)) {
			matching = append(matching, entry)
		}
	}
	slices.SortFunc(matching, CompareAuditNewestFirst)
	if len(matching) > limit {
		matching = matching[:limit]
	}
	for i := range matching {
		matching[i] = cloneAuditLog(matching[i])
	}
	return matching
}

func (s *MemoryStore) ListAuditLogs(_ context.Context, filter AuditFilter, after *AuditCursor, limit int) (AuditPage, error) {
	items := s.matchingAuditLogs(filter, after, limit+1)
	page := AuditPage{Items: items}
	if len(items) > limit {
		page.Items = items[:limit]
		next := CursorOf(page.Items[limit-1])
		page.Next = &next
	}
	return page, nil
}

func (s *MemoryStore) GetAuditLog(_ context.Context, auditLogID string) (AuditLog, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, entry := range s.auditLogs {
		if entry.ID == auditLogID {
			return cloneAuditLog(entry), nil
		}
	}
	return AuditLog{}, ErrNotFound
}

// memoryAuditExport is a snapshot of the entries an export holds.
type memoryAuditExport struct {
	entries   []AuditLog
	truncated bool
}

func (e memoryAuditExport) Truncated() bool { return e.truncated }

func (e memoryAuditExport) Entries() iter.Seq2[AuditLog, error] {
	return func(yield func(AuditLog, error) bool) {
		for _, entry := range e.entries {
			if !yield(entry, nil) {
				return
			}
		}
	}
}

func (e memoryAuditExport) Close() error { return nil }

func (s *MemoryStore) ExportAuditLogs(_ context.Context, filter AuditFilter, limit int) (AuditExport, error) {
	entries := s.matchingAuditLogs(filter, nil, limit+1)
	truncated := len(entries) > limit
	if truncated {
		entries = entries[:limit]
	}
	return memoryAuditExport{entries: entries, truncated: truncated}, nil
}
