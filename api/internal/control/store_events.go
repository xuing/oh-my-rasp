package control

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/ohmyrasp/control-plane/internal/tenancy"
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
	stored := event
	stored.OccurredAt = storedEventTime(event.OccurredAt)
	s.events[event.ID] = stored
	for _, rule := range s.alertRules {
		if MatchAlertRule(rule, event) {
			delivery := NewAlertDelivery(rule, event, s.now())
			delivery.ID = newID("adl")
			s.alertDeliveries[delivery.ID] = delivery
		}
	}
	return event, nil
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
		event.OccurredAt = storedEventTime(event.OccurredAt)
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

// storedEventTime keeps the microseconds Postgres keeps, so cursors and
// ordering behave the same in both stores.
func storedEventTime(at time.Time) time.Time {
	return at.UTC().Truncate(time.Microsecond)
}

func (s *MemoryStore) ListEvents(ctx context.Context, filter EventFilter, after *EventCursor, limit int) (EventPage, error) {
	scope := tenancy.FromContext(ctx)
	s.mu.RLock()
	defer s.mu.RUnlock()
	var events []SecurityEvent
	for _, event := range s.events {
		if filter.Matches(scope, event) && (after == nil || after.Precedes(event)) {
			events = append(events, event)
		}
	}
	slices.SortFunc(events, CompareEventsNewestFirst)
	page := EventPage{Items: make([]SecurityEvent, 0, min(len(events), limit))}
	for _, event := range events[:min(len(events), limit)] {
		page.Items = append(page.Items, s.browsedEvent(event))
	}
	if len(events) > limit {
		last := page.Items[limit-1]
		page.Next = &EventCursor{OccurredAt: last.OccurredAt, ID: last.ID}
	}
	return page, nil
}

func (s *MemoryStore) EventFacets(ctx context.Context, filter EventFilter) (EventFacets, error) {
	scope := tenancy.FromContext(ctx)
	s.mu.RLock()
	defer s.mu.RUnlock()
	facets := EventFacets{Types: map[string]int{}, Severities: map[string]int{}, Actions: map[string]int{}, Hooks: map[string]int{}}
	for _, event := range s.events {
		if !filter.Matches(scope, event) {
			continue
		}
		facets.Total++
		facets.Types[event.Type]++
		facets.Severities[EventSeverity(event.Severity)]++
		facets.Actions[EventAction(event.Attributes)]++
		if event.Hook != "" {
			facets.Hooks[event.Hook]++
		}
	}
	return facets, nil
}

func (s *MemoryStore) GetEvent(ctx context.Context, eventID string) (SecurityEvent, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	event, ok := s.events[eventID]
	if !ok || event.PurgedAt != nil || !tenancy.FromContext(ctx).Allows(event.ApplicationID) {
		return SecurityEvent{}, ErrNotFound
	}
	return s.browsedEvent(event), nil
}

// browsedEvent adds what browsing shows beside the stored event: the
// reporting agent and the current name of the user who deleted it.
func (s *MemoryStore) browsedEvent(event SecurityEvent) SecurityEvent {
	if agent, ok := s.agents[event.AgentID]; ok {
		event.Agent = &EventAgent{ID: agent.ID, Hostname: agent.Hostname, Alias: agent.Alias}
	}
	if event.DeletedBy != nil {
		deleter := *event.DeletedBy
		if user, ok := s.users[deleter.UserID]; ok {
			deleter.Name, deleter.Email = user.Name, user.Email
		} else {
			deleter.UserID = ""
		}
		event.DeletedBy = &deleter
	}
	return event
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

func (s *MemoryStore) DeleteEvents(ctx context.Context, actorID string, eventIDs []string) ([]string, error) {
	return s.changeEvents(ctx, actorID, "event.recycle.delete", eventIDs, func(event *SecurityEvent, now time.Time) bool {
		if event.DeletedAt != nil {
			return false
		}
		event.DeletedAt = &now
		event.DeletedBy = &EventDeleter{UserID: actorID, Email: s.users[actorID].Email}
		return true
	})
}

func (s *MemoryStore) RestoreEvents(ctx context.Context, actorID string, eventIDs []string) ([]string, error) {
	return s.changeEvents(ctx, actorID, "event.recycle.restore", eventIDs, func(event *SecurityEvent, _ time.Time) bool {
		if event.DeletedAt == nil || event.PurgedAt != nil {
			return false
		}
		event.DeletedAt, event.DeletedBy = nil, nil
		return true
	})
}

// PurgeEvents keeps each purged event as a payload-less tombstone. This store
// has no analytics copy to delete, so the payload goes at once.
func (s *MemoryStore) PurgeEvents(ctx context.Context, actorID string, eventIDs []string) ([]string, error) {
	return s.changeEvents(ctx, actorID, "event.recycle.purge", eventIDs, func(event *SecurityEvent, now time.Time) bool {
		if event.DeletedAt == nil || event.PurgedAt != nil {
			return false
		}
		event.PurgedAt = &now
		event.Message, event.Hook, event.Algorithm, event.Severity = "", "", "", ""
		event.PolicyID, event.PolicyVersion, event.Attributes = "", 0, nil
		return true
	})
}

// changeEvents applies change to each event of the caller's applications and
// audits the ids it changed.
func (s *MemoryStore) changeEvents(ctx context.Context, actorID string, action string, eventIDs []string, change func(*SecurityEvent, time.Time) bool) ([]string, error) {
	scope := tenancy.FromContext(ctx)
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	changed := []string{}
	for _, id := range eventIDs {
		event, ok := s.events[id]
		if !ok || !scope.Allows(event.ApplicationID) || !change(&event, now) {
			continue
		}
		s.events[id] = event
		changed = append(changed, id)
	}
	if len(changed) > 0 {
		s.audit(actorID, action, "events", map[string]any{"ids": changed, "count": len(changed)})
	}
	return changed, nil
}

func listLimit(limit int) int {
	if limit <= 0 {
		return 500
	}
	return min(limit, 1000)
}
