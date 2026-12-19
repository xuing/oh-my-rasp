package control

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"github.com/ohmyrasp/control-plane/internal/tenancy"
	"math"
	"slices"
	"sort"
	"strings"
	"time"
)

func (s *MemoryStore) IngestEvent(_ context.Context, event SecurityEvent) (SecurityEvent, error) {
	if event.Type == "" {
		return SecurityEvent{}, fmt.Errorf("%w: event type is required", ErrInvalid)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	event.ID = newID("evt")
	if event.OccurredAt.IsZero() {
		event.OccurredAt = s.now()
	}
	s.events[event.ID] = event
	for _, rule := range s.alertRules {
		if MatchAlertRule(rule, event) {
			delivery := NewAlertDelivery(rule, event, s.now())
			delivery.ID = newID("adl")
			s.alertDeliveries[delivery.ID] = delivery
		}
	}
	return event, nil
}

// ValidateReportedPolicyVersion refuses, at pointer, a policy version an
// agent reports that no store can hold: every table that holds a policy
// version stores it as a PostgreSQL INTEGER, 32 bits, while the agent
// contract reads it into a Go int.
func ValidateReportedPolicyVersion(pointer string, version int) error {
	if version < math.MinInt32 || version > math.MaxInt32 {
		return InvalidField(pointer, FieldOutOfRange, fmt.Sprintf("must be between %d and %d", math.MinInt32, math.MaxInt32))
	}
	return nil
}

// ScopedBatchEventID derives a deterministic storage ID scoped to
// (application_id, environment_id, agent_id, client_event_id) so distinct
// agents or scopes reusing the same client_event_id never collide.
func ScopedBatchEventID(applicationID string, environmentID string, agentID string, clientEventID string) string {
	clientEventID = strings.TrimSpace(clientEventID)
	if clientEventID == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(
		strings.TrimSpace(applicationID) + "\x00" +
			strings.TrimSpace(environmentID) + "\x00" +
			strings.TrimSpace(agentID) + "\x00" +
			clientEventID,
	))
	return "evt_" + hex.EncodeToString(sum[:16])
}

func (s *MemoryStore) IngestEventsBatch(_ context.Context, events []SecurityEvent) (EventBatchIngestResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var result EventBatchIngestResult
	now := s.now().UTC()
	for _, event := range events {
		id := ScopedBatchEventID(event.ApplicationID, event.EnvironmentID, event.AgentID, event.ID)
		if id == "" {
			id = newID("evt")
		}
		if _, exists := s.events[id]; exists {
			result.Deduplicated++
			continue
		}
		event.ID = id
		if event.OccurredAt.IsZero() {
			event.OccurredAt = now
		}
		s.events[event.ID] = event
		result.Accepted++
		for _, rule := range s.alertRules {
			if MatchAlertRule(rule, event) {
				delivery := NewAlertDelivery(rule, event, now)
				delivery.ID = newID("adl")
				s.alertDeliveries[delivery.ID] = delivery
			}
		}
	}
	return result, nil
}

func (s *MemoryStore) ListEvents(_ context.Context, query SecurityEventQuery) ([]SecurityEvent, error) {
	query = NormalizeSecurityEventQuery(query)
	s.mu.RLock()
	defer s.mu.RUnlock()
	if query.ID != "" {
		if event, ok := s.events[query.ID]; ok && SecurityEventMatchesQuery(event, query) && !slices.Contains(query.ExcludeIDs, event.ID) {
			return []SecurityEvent{event}, nil
		}
		return nil, nil
	}
	excluded := make(map[string]struct{}, len(query.ExcludeIDs))
	for _, id := range query.ExcludeIDs {
		excluded[id] = struct{}{}
	}
	events := make([]SecurityEvent, 0)
	for _, event := range s.events {
		if _, skip := excluded[event.ID]; skip {
			continue
		}
		if SecurityEventMatchesQuery(event, query) {
			events = append(events, event)
		}
	}
	sort.Slice(events, func(i, j int) bool {
		if events[i].OccurredAt.Equal(events[j].OccurredAt) {
			return events[i].ID > events[j].ID
		}
		return events[i].OccurredAt.After(events[j].OccurredAt)
	})
	if len(events) > query.Limit {
		events = events[:query.Limit]
	}
	return events, nil
}

func (s *MemoryStore) EventFreshness(ctx context.Context) (map[string]time.Time, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	latest := make(map[string]time.Time)
	scope := tenancy.FromContext(ctx)
	for _, event := range s.events {
		if !scope.Allows(event.ApplicationID) || event.DeletedAt != nil || event.Type == "" || event.OccurredAt.IsZero() {
			continue
		}
		if prev, ok := latest[event.Type]; !ok || prev.Before(event.OccurredAt) {
			latest[event.Type] = event.OccurredAt
		}
	}
	return latest, nil
}

func (s *MemoryStore) SoftDeleteEvents(_ context.Context, actorID string, request EventRecycleBinRequest) (EventRecycleBinReport, error) {
	ids, err := NormalizeEventRecycleBinIDs(request.IDs)
	if err != nil {
		return EventRecycleBinReport{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	deletedAt := s.now()
	changed := make([]string, 0, len(ids))
	for _, id := range ids {
		event, ok := s.events[id]
		if !ok || event.DeletedAt != nil {
			continue
		}
		event.DeletedAt = &deletedAt
		event.DeletedBy = actorID
		s.events[id] = event
		changed = append(changed, id)
	}
	if len(changed) > 0 {
		s.audit(actorID, "event.recycle.delete", "events", map[string]any{"ids": changed, "count": len(changed)})
	}
	return EventRecycleBinReport{IDs: changed, Count: len(changed)}, nil
}

func (s *MemoryStore) RestoreDeletedEvents(_ context.Context, actorID string, request EventRecycleBinRequest) (EventRecycleBinReport, error) {
	ids, err := NormalizeEventRecycleBinIDs(request.IDs)
	if err != nil {
		return EventRecycleBinReport{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	changed := make([]string, 0, len(ids))
	for _, id := range ids {
		event, ok := s.events[id]
		if !ok || event.DeletedAt == nil {
			continue
		}
		event.DeletedAt = nil
		event.DeletedBy = ""
		s.events[id] = event
		changed = append(changed, id)
	}
	if len(changed) > 0 {
		s.audit(actorID, "event.recycle.restore", "events", map[string]any{"ids": changed, "count": len(changed)})
	}
	return EventRecycleBinReport{IDs: changed, Count: len(changed)}, nil
}

func (s *MemoryStore) PurgeDeletedEvents(_ context.Context, actorID string, request EventRecycleBinRequest) (EventRecycleBinReport, error) {
	ids, err := NormalizeEventRecycleBinIDs(request.IDs)
	if err != nil {
		return EventRecycleBinReport{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	changed := make([]string, 0, len(ids))
	for _, id := range ids {
		event, ok := s.events[id]
		if !ok || event.DeletedAt == nil {
			continue
		}
		delete(s.events, id)
		for deliveryID, delivery := range s.alertDeliveries {
			if delivery.EventID == id {
				delete(s.alertDeliveries, deliveryID)
			}
		}
		changed = append(changed, id)
	}
	if len(changed) > 0 {
		s.audit(actorID, "event.recycle.purge", "events", map[string]any{"ids": changed, "count": len(changed)})
	}
	return EventRecycleBinReport{IDs: changed, Count: len(changed)}, nil
}

func NormalizeSecurityEventQuery(query SecurityEventQuery) SecurityEventQuery {
	query.Limit = listLimit(query.Limit)
	return query
}

func NormalizeEventRecycleBinIDs(ids []string) ([]string, error) {
	normalized := normalizedIDs(ids)
	if len(normalized) == 0 {
		return nil, fmt.Errorf("%w: event id is required", ErrInvalid)
	}
	if len(normalized) > 1000 {
		return nil, fmt.Errorf("%w: too many event ids", ErrInvalid)
	}
	return normalized, nil
}

func SecurityEventMatchesQuery(event SecurityEvent, query SecurityEventQuery) bool {
	if query.DeletedOnly && event.DeletedAt == nil || !query.IncludeDeleted && !query.DeletedOnly && event.DeletedAt != nil {
		return false
	}
	if !query.CursorOccurredAt.IsZero() && (event.OccurredAt.After(query.CursorOccurredAt) ||
		event.OccurredAt.Equal(query.CursorOccurredAt) && (query.CursorID == "" || event.ID >= query.CursorID)) {
		return false
	}
	return query.Scope.Allows(event.ApplicationID) && (query.ID == "" || query.ID == event.ID) &&
		(query.Type == "" || query.Type == event.Type) &&
		(query.ApplicationID == "" || query.ApplicationID == event.ApplicationID) &&
		(query.EnvironmentID == "" || query.EnvironmentID == event.EnvironmentID) &&
		(query.AgentID == "" || query.AgentID == event.AgentID) &&
		(query.PolicyID == "" || query.PolicyID == event.PolicyID) &&
		(query.Severity == "" || query.Severity == event.Severity) &&
		(query.Hook == "" || query.Hook == event.Hook) &&
		(query.OccurredAfter.IsZero() || !event.OccurredAt.Before(query.OccurredAfter)) &&
		(query.OccurredBefore.IsZero() || !event.OccurredAt.After(query.OccurredBefore))
}

func listLimit(limit int) int {
	if limit <= 0 {
		return 500
	}
	return min(limit, 1000)
}
