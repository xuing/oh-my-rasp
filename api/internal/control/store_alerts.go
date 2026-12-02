package control

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/ohmyrasp/control-plane/internal/declarative"
	"github.com/ohmyrasp/control-plane/internal/tenancy"
)

func (s *MemoryStore) ListAlertRules(_ context.Context, queries ...AlertRuleQuery) ([]AlertRule, error) {
	query := first(queries)
	s.mu.RLock()
	defer s.mu.RUnlock()
	rules := make([]AlertRule, 0, len(s.alertRules))
	for _, rule := range s.alertRules {
		if !alertRuleMatchesQuery(rule, query) {
			continue
		}
		rules = append(rules, rule)
	}
	sort.Slice(rules, func(i, j int) bool { return rules[i].Name < rules[j].Name })
	return rules, nil
}

func (s *MemoryStore) CreateAlertRule(_ context.Context, actorID string, input AlertRule) (AlertRule, error) {
	rule, err := PrepareAlertRule(input, s.now())
	if err != nil {
		return AlertRule{}, err
	}
	rule.ID = newID("alr")
	s.mu.Lock()
	defer s.mu.Unlock()
	if rule.ApplicationID != "" {
		if _, ok := s.applications[rule.ApplicationID]; !ok {
			return AlertRule{}, ErrNotFound
		}
	}
	s.alertRules[rule.ID] = rule
	s.audit(actorID, "alert_rule.create", rule.ID, map[string]any{"name": rule.Name})
	return rule, nil
}

func (s *MemoryStore) UpdateAlertRule(ctx context.Context, actorID string, alertRuleID string, input AlertRule) (AlertRule, error) {
	rule, err := PrepareAlertRule(input, s.now())
	if err != nil {
		return AlertRule{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	current, ok := s.alertRules[alertRuleID]
	if !ok {
		return AlertRule{}, ErrNotFound
	}
	if scope := tenancy.FromContext(ctx); !scope.Allows(current.ApplicationID) || !scope.Allows(rule.ApplicationID) {
		return AlertRule{}, ErrForbidden
	}
	if rule.ApplicationID != "" {
		if _, ok := s.applications[rule.ApplicationID]; !ok {
			return AlertRule{}, ErrNotFound
		}
	}
	rule.ID = alertRuleID
	rule.CreatedAt = current.CreatedAt
	s.alertRules[alertRuleID] = rule
	s.audit(actorID, "alert_rule.update", alertRuleID, map[string]any{"name": rule.Name, "enabled": rule.Enabled})
	return rule, nil
}

func (s *MemoryStore) ListAlertDeliveries(_ context.Context, queries ...AlertDeliveryQuery) ([]AlertDelivery, error) {
	query := first(queries)
	s.mu.RLock()
	defer s.mu.RUnlock()
	deliveries := make([]AlertDelivery, 0, len(s.alertDeliveries))
	for _, delivery := range s.alertDeliveries {
		if !query.Scope.Matches(delivery.ApplicationID, query.ApplicationID) {
			continue
		}
		deliveries = append(deliveries, delivery)
	}
	sort.Slice(deliveries, func(i, j int) bool { return deliveries[i].CreatedAt.After(deliveries[j].CreatedAt) })
	return deliveries, nil
}

func (s *MemoryStore) ListQueuedAlertDeliveries(_ context.Context, limit int) ([]AlertDelivery, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if limit <= 0 {
		limit = 50
	}
	now := s.now().UTC()
	deliveries := make([]AlertDelivery, 0, len(s.alertDeliveries))
	for _, delivery := range s.alertDeliveries {
		if delivery.Status == "queued" && (delivery.NextAttemptAt == nil || !delivery.NextAttemptAt.After(now)) {
			deliveries = append(deliveries, delivery)
		}
	}
	sort.Slice(deliveries, func(i, j int) bool {
		if deliveries[i].CreatedAt.Equal(deliveries[j].CreatedAt) {
			return deliveries[i].ID < deliveries[j].ID
		}
		return deliveries[i].CreatedAt.Before(deliveries[j].CreatedAt)
	})
	if len(deliveries) > limit {
		deliveries = deliveries[:limit]
	}
	return deliveries, nil
}

func (s *MemoryStore) ClaimAlertDeliveries(_ context.Context, workerID string, limit int, leaseTTL time.Duration) ([]AlertDelivery, error) {
	workerID = strings.TrimSpace(workerID)
	if workerID == "" {
		return nil, fmt.Errorf("%w: worker_id is required", ErrInvalid)
	}
	if limit <= 0 {
		limit = 50
	}
	if leaseTTL <= 0 {
		leaseTTL = 60 * time.Second
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now().UTC()
	leaseUntil := now.Add(leaseTTL)
	candidates := make([]AlertDelivery, 0, len(s.alertDeliveries))
	for _, delivery := range s.alertDeliveries {
		if delivery.Status != "queued" {
			continue
		}
		if delivery.NextAttemptAt != nil && delivery.NextAttemptAt.After(now) {
			continue
		}
		if delivery.LeaseUntil != nil && delivery.LeaseUntil.After(now) {
			continue
		}
		candidates = append(candidates, delivery)
	}
	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].CreatedAt.Equal(candidates[j].CreatedAt) {
			return candidates[i].ID < candidates[j].ID
		}
		return candidates[i].CreatedAt.Before(candidates[j].CreatedAt)
	})
	if len(candidates) > limit {
		candidates = candidates[:limit]
	}
	claimed := make([]AlertDelivery, 0, len(candidates))
	for _, delivery := range candidates {
		leaseCopy := leaseUntil
		delivery.ClaimedBy = workerID
		delivery.LeaseUntil = &leaseCopy
		s.alertDeliveries[delivery.ID] = delivery
		claimed = append(claimed, delivery)
	}
	return claimed, nil
}

func (s *MemoryStore) CompleteAlertDelivery(_ context.Context, workerID string, deliveryID string, status string, lastError string, deliveredAt *time.Time, nextAttemptAt *time.Time) (AlertDelivery, error) {
	workerID = strings.TrimSpace(workerID)
	if workerID == "" {
		return AlertDelivery{}, fmt.Errorf("%w: worker_id is required", ErrInvalid)
	}
	if !slices.Contains([]string{"delivered", "failed", "queued"}, status) {
		return AlertDelivery{}, fmt.Errorf("%w: alert delivery status is not supported", ErrInvalid)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	delivery, ok := s.alertDeliveries[deliveryID]
	if !ok {
		return AlertDelivery{}, ErrNotFound
	}
	now := s.now().UTC()
	if delivery.Status != "queued" || delivery.ClaimedBy != workerID || delivery.LeaseUntil == nil || !delivery.LeaseUntil.After(now) {
		return AlertDelivery{}, ErrLeaseLost
	}
	delivery.Status = status
	delivery.Attempts++
	delivery.LastError = strings.TrimSpace(lastError)
	delivery.DeliveredAt = deliveredAt
	delivery.ClaimedBy = ""
	delivery.LeaseUntil = nil
	if status == "queued" && nextAttemptAt != nil {
		nextCopy := nextAttemptAt.UTC()
		delivery.NextAttemptAt = &nextCopy
	} else {
		delivery.NextAttemptAt = nil
	}
	s.alertDeliveries[deliveryID] = delivery
	return delivery, nil
}

func (s *MemoryStore) RecordAlertDeliveryAttempt(_ context.Context, deliveryID string, status string, lastError string, deliveredAt *time.Time) (AlertDelivery, error) {
	if !slices.Contains([]string{"delivered", "failed"}, status) {
		return AlertDelivery{}, fmt.Errorf("%w: alert delivery status is not supported", ErrInvalid)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	delivery, ok := s.alertDeliveries[deliveryID]
	if !ok {
		return AlertDelivery{}, ErrNotFound
	}
	delivery.Status = status
	delivery.Attempts++
	delivery.LastError = strings.TrimSpace(lastError)
	delivery.DeliveredAt = deliveredAt
	delivery.ClaimedBy = ""
	delivery.LeaseUntil = nil
	delivery.NextAttemptAt = nil
	s.alertDeliveries[deliveryID] = delivery
	return delivery, nil
}

func DefaultAlertRules(now time.Time) []AlertRule {
	return []AlertRule{
		{
			ID:          "alr_critical_attack",
			Name:        "Critical attack event",
			Description: "Notify security owners when critical attack events are ingested.",
			Enabled:     true,
			EventType:   "attack",
			Severity:    "critical",
			Condition:   "severity == critical",
			Target:      "security-operations",
			CreatedAt:   now,
			UpdatedAt:   now,
		},
		{
			ID:          "alr_agent_crash",
			Name:        "Agent crash",
			Description: "Open an operational alert when an Agent crash is reported.",
			Enabled:     true,
			EventType:   "crash",
			Severity:    "high",
			Condition:   "event_type == crash",
			Target:      "platform-operations",
			CreatedAt:   now,
			UpdatedAt:   now,
		},
	}
}

func PrepareAlertRule(input AlertRule, now time.Time) (AlertRule, error) {
	input.ApplicationID = strings.TrimSpace(input.ApplicationID)
	input.Name = strings.TrimSpace(input.Name)
	input.EventType = strings.ToLower(strings.TrimSpace(input.EventType))
	input.Severity = strings.ToLower(strings.TrimSpace(input.Severity))
	input.Condition = strings.TrimSpace(input.Condition)
	input.Target = strings.TrimSpace(input.Target)
	if input.Name == "" {
		return AlertRule{}, fmt.Errorf("%w: alert rule name is required", ErrInvalid)
	}
	if input.EventType == "" {
		return AlertRule{}, fmt.Errorf("%w: alert rule event type is required", ErrInvalid)
	}
	if !slices.Contains([]string{"attack", "hook", "performance", "crash", "error", "dependency"}, input.EventType) {
		return AlertRule{}, fmt.Errorf("%w: alert rule event type is not supported", ErrInvalid)
	}
	if input.Severity == "" {
		input.Severity = "high"
	}
	if !slices.Contains([]string{"critical", "high", "medium", "low"}, input.Severity) {
		return AlertRule{}, fmt.Errorf("%w: alert rule severity is not supported", ErrInvalid)
	}
	if input.Condition == "" {
		input.Condition = "true"
	}
	if input.Target == "" {
		return AlertRule{}, fmt.Errorf("%w: alert rule target is required", ErrInvalid)
	}
	if input.CreatedAt.IsZero() {
		input.CreatedAt = now
	}
	input.UpdatedAt = now
	return input, nil
}

func alertRuleMatchesQuery(rule AlertRule, query AlertRuleQuery) bool {
	if !query.Scope.Allows(rule.ApplicationID) {
		return false
	}
	if query.ApplicationID == "" {
		return true
	}
	return rule.ApplicationID == "" || rule.ApplicationID == query.ApplicationID
}

func MatchAlertRule(rule AlertRule, event SecurityEvent) bool {
	if !rule.Enabled || rule.EventType != event.Type {
		return false
	}
	if rule.ApplicationID != "" && rule.ApplicationID != event.ApplicationID {
		return false
	}
	condition := strings.TrimSpace(rule.Condition)
	if condition == "" || strings.EqualFold(condition, "true") {
		return true
	}
	parts := strings.Split(condition, "&&")
	for _, part := range parts {
		if !matchAlertClause(part, event) {
			return false
		}
	}
	return true
}

func matchAlertClause(clause string, event SecurityEvent) bool {
	matches := declarative.ConditionPattern.FindStringSubmatch(strings.TrimSpace(clause))
	if matches == nil {
		return false
	}
	left := strings.ToLower(strings.TrimSpace(matches[1]))
	operator := strings.ToLower(strings.TrimSpace(matches[2]))
	right := declarative.Unquote(matches[3])
	if right == "" {
		return false
	}
	var target string
	switch left {
	case "severity", "event.severity":
		target = event.Severity
	case "event_type", "type", "event.type":
		target = event.Type
	case "hook", "event.hook":
		target = event.Hook
	case "algorithm", "event.algorithm":
		var regex *regexp.Regexp
		if operator == "matches" {
			compiled, err := regexp.Compile(right)
			if err != nil {
				return false
			}
			regex = compiled
		}
		return matchAlgorithmCondition(event.Algorithm, operator, right, regex)
	default:
		return false
	}
	switch operator {
	case "==":
		return strings.EqualFold(target, right)
	case "!=":
		return !strings.EqualFold(target, right)
	case "matches":
		compiled, err := regexp.Compile(right)
		if err != nil {
			return false
		}
		return compiled.MatchString(target)
	default:
		return strings.Contains(strings.ToLower(target), strings.ToLower(right))
	}
}

func NewAlertDelivery(rule AlertRule, event SecurityEvent, now time.Time) AlertDelivery {
	return AlertDelivery{
		ApplicationID: event.ApplicationID,
		AlertRuleID:   rule.ID,
		AlertRuleName: rule.Name,
		EventID:       event.ID,
		EventType:     event.Type,
		Severity:      rule.Severity,
		Target:        rule.Target,
		Status:        "queued",
		Attempts:      0,
		CreatedAt:     now,
	}
}
