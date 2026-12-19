package control

import (
	"container/heap"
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

// recordedActor is the actor with the id as they are now: the account's email
// and name, or only the id for an account that is gone. An empty id is the
// system. The caller holds the lock.
func (s *MemoryStore) recordedActor(actorID string) RecordedActor {
	if actorID == "" {
		return RecordedActor{Kind: ActorSystem}
	}
	if user, ok := s.users[actorID]; ok {
		return UserActor(user.ID, user.Email, user.Name)
	}
	return UserActor(actorID, "", "")
}

// audit records what actorID did, naming the actor as the account is now: the
// log keeps that name and email whatever happens to the account. The caller
// holds the write lock.
func (s *MemoryStore) audit(actorID string, action string, resource string, details map[string]any) {
	s.auditAs(s.recordedActor(actorID), action, resource, details)
}

// auditAs records what actor did, for a change that has already named its
// actor elsewhere, so that both say the same.
func (s *MemoryStore) auditAs(actor RecordedActor, action string, resource string, details map[string]any) {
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

// oldestAtTheRoot is a heap of entries whose root is the one that sorts last in
// a list, the first to give way when a newer entry arrives.
type oldestAtTheRoot []AuditLog

func (h oldestAtTheRoot) Len() int           { return len(h) }
func (h oldestAtTheRoot) Less(i, j int) bool { return CompareAuditNewestFirst(h[i], h[j]) > 0 }
func (h oldestAtTheRoot) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *oldestAtTheRoot) Push(entry any)    { *h = append(*h, entry.(AuditLog)) }
func (h *oldestAtTheRoot) Pop() any {
	old := *h
	entry := old[len(old)-1]
	*h = old[:len(old)-1]
	return entry
}

// matchingAuditLogs is the entries f selects after the cursor, newest first,
// at most limit of them. It keeps no more than limit entries while it reads
// the whole log, so what it allocates scales with the limit and not with how
// many entries match.
func (s *MemoryStore) matchingAuditLogs(f AuditFilter, after *AuditCursor, limit int) []AuditLog {
	s.mu.RLock()
	defer s.mu.RUnlock()
	newest := make(oldestAtTheRoot, 0, min(limit, len(s.auditLogs)))
	for _, entry := range s.auditLogs {
		if !f.Matches(entry) || (after != nil && !after.Precedes(entry)) {
			continue
		}
		switch {
		case len(newest) < limit:
			heap.Push(&newest, entry)
		case CompareAuditNewestFirst(entry, newest[0]) < 0:
			newest[0] = entry
			heap.Fix(&newest, 0)
		}
	}
	slices.SortFunc(newest, CompareAuditNewestFirst)
	for i := range newest {
		newest[i] = cloneAuditLog(newest[i])
	}
	return newest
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
