package control

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/ohmyrasp/control-plane/internal/tenancy"
)

func (s *MemoryStore) IngestEvent(_ context.Context, event SecurityEvent) (SecurityEvent, error) {
	if event.Type == "" {
		return SecurityEvent{}, fmt.Errorf("%w: event type is required", ErrInvalid)
	}
	attributes, err := canonicalEventAttributes(event.Attributes)
	if err != nil {
		return SecurityEvent{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	event.ID = newID("evt")
	if event.OccurredAt.IsZero() {
		event.OccurredAt = s.now()
	}
	event.ReportedSeverity = reportedSeverityOf(event)
	stored := event
	stored.Attributes = attributes
	stored.OccurredAt = storedEventTime(event.OccurredAt)
	s.events[event.ID] = stored
	for _, rule := range s.alertRules {
		if MatchAlertRule(rule, stored) {
			delivery := NewAlertDelivery(rule, stored, s.now())
			delivery.ID = newID("adl")
			s.alertDeliveries[delivery.ID] = delivery
		}
	}
	event.Attributes = cloneEventAttributes(attributes)
	return event, nil
}

// reportedSeverityOf is the severity an agent reported: the one the ingest
// edge recorded, else the one the event carries.
func reportedSeverityOf(event SecurityEvent) string {
	if event.ReportedSeverity != "" {
		return event.ReportedSeverity
	}
	return event.Severity
}

// canonicalEventAttributes reads attributes the way stored ones read back
// from Postgres: through JSON, so numbers, nested values and absent
// attributes look alike in both stores, and the store shares nothing with the
// caller's map.
func canonicalEventAttributes(attributes map[string]any) (map[string]any, error) {
	encoded, err := json.Marshal(attributes)
	if err != nil {
		return nil, fmt.Errorf("%w: event attributes are not valid JSON", ErrInvalid)
	}
	canonical := map[string]any{}
	if err := json.Unmarshal(encoded, &canonical); err != nil || canonical == nil {
		canonical = map[string]any{}
	}
	return canonical, nil
}

// cloneEventAttributes copies attributes that are already canonical: maps,
// slices and scalars.
func cloneEventAttributes(attributes map[string]any) map[string]any {
	if attributes == nil {
		return nil
	}
	cloned := make(map[string]any, len(attributes))
	for key, value := range attributes {
		cloned[key] = cloneJSONValue(value)
	}
	return cloned
}

func cloneJSONValue(value any) any {
	switch typed := value.(type) {
	case map[string]any:
		return cloneEventAttributes(typed)
	case []any:
		cloned := make([]any, len(typed))
		for i, item := range typed {
			cloned[i] = cloneJSONValue(item)
		}
		return cloned
	default:
		return value
	}
}

// cloneEvent copies an event so that what the store returns shares nothing
// with what it keeps.
func cloneEvent(event SecurityEvent) SecurityEvent {
	event.Attributes = cloneEventAttributes(event.Attributes)
	if event.DeletedAt != nil {
		at := *event.DeletedAt
		event.DeletedAt = &at
	}
	if event.PurgedAt != nil {
		at := *event.PurgedAt
		event.PurgedAt = &at
	}
	if event.DeletedBy != nil {
		deleter := *event.DeletedBy
		event.DeletedBy = &deleter
	}
	if event.Agent != nil {
		agent := *event.Agent
		event.Agent = &agent
	}
	return event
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
	canonical := make([]map[string]any, len(events))
	for i, event := range events {
		attributes, err := canonicalEventAttributes(event.Attributes)
		if err != nil {
			return EventBatchIngestResult{}, err
		}
		canonical[i] = attributes
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var result EventBatchIngestResult
	now := s.now().UTC()
	for i, event := range events {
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
		event.Attributes = canonical[i]
		event.ReportedSeverity = reportedSeverityOf(event)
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
	facets := EventFacets{Types: map[string]int{}, Severities: map[string]int{}, Actions: map[string]int{}}
	hooks := map[string]int{}
	for _, event := range s.events {
		if !filter.Matches(scope, event) {
			continue
		}
		facets.Total++
		facets.Types[event.Type]++
		facets.Severities[NormalizeEventSeverity(event.Severity)]++
		facets.Actions[EventAction(event.Attributes)]++
		if event.Hook != "" {
			hooks[event.Hook]++
		}
	}
	facets.Hooks = busiestHooks(hooks)
	return facets, nil
}

// busiestHooks keeps the MaxEventHookFacets hooks with the most events, ties
// broken by hook compared byte by byte, as the Postgres query orders them.
func busiestHooks(counts map[string]int) map[string]int {
	names := slices.Sorted(maps.Keys(counts))
	slices.SortStableFunc(names, func(a, b string) int { return counts[b] - counts[a] })
	busiest := make(map[string]int, min(len(names), MaxEventHookFacets))
	for _, name := range names[:min(len(names), MaxEventHookFacets)] {
		busiest[name] = counts[name]
	}
	return busiest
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
	event = cloneEvent(event)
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

func (s *MemoryStore) DeleteEvents(_ context.Context, actorID string, eventIDs []string) ([]string, error) {
	return s.changeEvents(actorID, "event.recycle.delete", eventIDs, func(event *SecurityEvent, actor User, now time.Time) bool {
		if event.DeletedAt != nil {
			return false
		}
		event.DeletedAt = &now
		event.DeletedBy = &EventDeleter{UserID: actor.ID, Email: actor.Email}
		return true
	})
}

func (s *MemoryStore) RestoreEvents(_ context.Context, actorID string, eventIDs []string) ([]string, error) {
	return s.changeEvents(actorID, "event.recycle.restore", eventIDs, func(event *SecurityEvent, _ User, _ time.Time) bool {
		if event.DeletedAt == nil || event.PurgedAt != nil {
			return false
		}
		event.DeletedAt, event.DeletedBy = nil, nil
		return true
	})
}

// PurgeEvents keeps each purged event as a payload-less tombstone. This store
// has no analytics copy to delete, so the payload goes at once.
func (s *MemoryStore) PurgeEvents(_ context.Context, actorID string, eventIDs []string) ([]string, error) {
	return s.changeEvents(actorID, "event.recycle.purge", eventIDs, func(event *SecurityEvent, _ User, now time.Time) bool {
		if event.DeletedAt == nil || event.PurgedAt != nil {
			return false
		}
		event.PurgedAt = &now
		event.Message, event.Hook, event.Algorithm, event.Severity, event.ReportedSeverity = "", "", "", "", ""
		event.PolicyID, event.PolicyVersion, event.Attributes = "", 0, nil
		return true
	})
}

// changeEvents applies change to the events of a batch and audits the ids it
// changed. The batch is judged against the actor as they are now, under the
// store's lock: an actor who is gone or disabled, an event outside the
// applications the actor may see, or (for an actor who may not see every
// application) an event that does not exist refuses the whole batch. The
// edge's decision was made on the actor and events as they were then.
func (s *MemoryStore) changeEvents(actorID string, action string, eventIDs []string, change func(*SecurityEvent, User, time.Time) bool) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	actor, ok := s.users[actorID]
	if !ok || actor.DisabledAt != nil {
		return nil, ErrUnauthorized
	}
	if scope := actor.EntitlementScope(); scope != nil {
		for _, id := range eventIDs {
			if event, ok := s.events[id]; !ok || !scope.Allows(event.ApplicationID) {
				return nil, ErrForbidden
			}
		}
	}
	now := s.now()
	changed := []string{}
	for _, id := range eventIDs {
		event, ok := s.events[id]
		if !ok || !change(&event, actor, now) {
			continue
		}
		s.events[id] = event
		changed = append(changed, id)
	}
	if len(changed) > 0 {
		s.audit(actorID, action, "events", map[string]any{"ids": slices.Clone(changed), "count": len(changed)})
	}
	return changed, nil
}

func listLimit(limit int) int {
	if limit <= 0 {
		return 500
	}
	return min(limit, 1000)
}
