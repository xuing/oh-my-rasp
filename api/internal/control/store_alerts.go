package control

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/ohmyrasp/control-plane/internal/tenancy"
)

func (s *MemoryStore) ListAlertRules(_ context.Context, queries ...AlertRuleQuery) ([]AlertRule, error) {
	query := first(queries)
	s.mu.RLock()
	defer s.mu.RUnlock()
	rules := make([]AlertRule, 0, len(s.alertRules))
	for _, rule := range s.alertRules {
		if !s.alertRuleLiveLocked(rule) || !alertRuleMatchesQuery(rule, query) {
			continue
		}
		rules = append(rules, s.withLastDeliveryLocked(rule, query.Scope, query.ApplicationID))
	}
	sort.Slice(rules, func(i, j int) bool {
		if rules[i].Name != rules[j].Name {
			return rules[i].Name < rules[j].Name
		}
		return rules[i].ID < rules[j].ID
	})
	return rules, nil
}

func (s *MemoryStore) GetAlertRule(ctx context.Context, alertRuleID string) (AlertRule, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rule, ok := s.alertRules[alertRuleID]
	if !ok || !s.alertRuleLiveLocked(rule) || !alertRuleVisible(tenancy.FromContext(ctx), rule) {
		return AlertRule{}, ErrNotFound
	}
	return s.withLastDeliveryLocked(rule, tenancy.FromContext(ctx), ""), nil
}

func (s *MemoryStore) CreateAlertRule(ctx context.Context, actorID string, input AlertRule) (AlertRule, error) {
	rule, err := PrepareAlertRule(input, s.now())
	if err != nil {
		return AlertRule{}, err
	}
	rule.ID = newID("alr")
	rule.Activation = 1
	s.mu.Lock()
	defer s.mu.Unlock()
	if !tenancy.FromContext(ctx).Allows(rule.ApplicationID) {
		return AlertRule{}, ErrForbidden
	}
	if rule.ApplicationID != "" {
		if _, ok := s.applications[rule.ApplicationID]; !ok {
			return AlertRule{}, InvalidField("/application_id", FieldNotFound, "does not name an application")
		}
	}
	s.alertRules[rule.ID] = rule
	s.audit(actorID, "alert_rule.create", rule.ID, map[string]any{"name": rule.Name})
	return rule, nil
}

func (s *MemoryStore) UpdateAlertRule(ctx context.Context, actorID string, alertRuleID string, patch AlertRulePatch) (AlertRule, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	current, ok := s.alertRules[alertRuleID]
	if !ok || !s.alertRuleLiveLocked(current) || !alertRuleVisible(tenancy.FromContext(ctx), current) {
		return AlertRule{}, ErrNotFound
	}
	if !tenancy.FromContext(ctx).Allows(current.ApplicationID) {
		return AlertRule{}, ErrForbidden
	}
	updated, err := ApplyAlertRulePatch(current, patch, s.now())
	if err != nil {
		return AlertRule{}, err
	}
	if current.Enabled && !updated.Enabled {
		updated.Activation++
	}
	s.alertRules[alertRuleID] = updated
	if !updated.Enabled {
		s.cancelQueuedDeliveriesLocked(alertRuleID)
	}
	s.audit(actorID, "alert_rule.update", alertRuleID, map[string]any{"name": updated.Name, "enabled": updated.Enabled})
	return s.withLastDeliveryLocked(updated, tenancy.FromContext(ctx), ""), nil
}

// DeleteAlertRule keeps the row, so past deliveries still name their rule;
// the rule leaves every read and matches nothing from now on.
func (s *MemoryStore) DeleteAlertRule(ctx context.Context, actorID string, alertRuleID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	rule, ok := s.alertRules[alertRuleID]
	if !ok || !s.alertRuleLiveLocked(rule) || !alertRuleVisible(tenancy.FromContext(ctx), rule) {
		return ErrNotFound
	}
	if !tenancy.FromContext(ctx).Allows(rule.ApplicationID) {
		return ErrForbidden
	}
	now := s.now()
	rule.DeletedAt = &now
	rule.Activation++
	s.alertRules[alertRuleID] = rule
	s.cancelQueuedDeliveriesLocked(alertRuleID)
	s.audit(actorID, "alert_rule.delete", alertRuleID, map[string]any{"name": rule.Name})
	return nil
}

// cancelQueuedDeliveriesLocked cancels the rule's deliveries that have not
// begun to send, including one a worker has claimed, whose send is then
// refused and whose completion loses its lease. A delivery in flight is left
// to finish and record what happened.
func (s *MemoryStore) cancelQueuedDeliveriesLocked(alertRuleID string) {
	now := s.now().UTC()
	for _, delivery := range s.alertDeliveries {
		if delivery.AlertRuleID == alertRuleID && delivery.unsent(now) {
			s.cancelLocked(delivery)
		}
	}
}

func (s *MemoryStore) cancelLocked(delivery AlertDelivery) {
	delivery.Status = "cancelled"
	delivery.ClaimedBy, delivery.LeaseUntil, delivery.NextAttemptAt, delivery.DispatchingAt = "", nil, nil, nil
	s.alertDeliveries[delivery.ID] = delivery
}

// copied returns the delivery with copies of the times it points to, so a
// caller holding a delivery and the store never share one.
func (d AlertDelivery) copied() AlertDelivery {
	for _, at := range []**time.Time{&d.DeliveredAt, &d.LeaseUntil, &d.NextAttemptAt, &d.DispatchingAt} {
		if *at != nil {
			copied := **at
			*at = &copied
		}
	}
	return d
}

// unsent reports whether the delivery is queued and no worker is sending it
// under a lease that still holds.
func (d AlertDelivery) unsent(now time.Time) bool {
	return d.Status == "queued" && !(d.DispatchingAt != nil && d.LeaseUntil != nil && d.LeaseUntil.After(now))
}

// sendableLocked reports whether the delivery may still be sent: its rule is
// in the activation that queued it, and both the rule's application and the
// delivery's are live.
func (s *MemoryStore) sendableLocked(delivery AlertDelivery) bool {
	rule, ok := s.alertRules[delivery.AlertRuleID]
	return ok && rule.Enabled && rule.DeletedAt == nil && rule.Activation == delivery.RuleActivation &&
		s.applicationLiveLocked(rule.ApplicationID) && s.applicationLiveLocked(delivery.ApplicationID)
}

// withLastDeliveryLocked sets the rule's newest delivery among those the
// caller may see: its scope, the application filter of the request and live
// applications.
func (s *MemoryStore) withLastDeliveryLocked(rule AlertRule, scope tenancy.Scope, applicationID string) AlertRule {
	var newest *AlertDelivery
	for _, delivery := range s.alertDeliveries {
		if delivery.AlertRuleID == rule.ID && s.deliveryVisibleLocked(delivery, scope, applicationID) && (newest == nil || alertDeliveryNewer(delivery, *newest)) {
			newest = &delivery
		}
	}
	rule.LastDelivery = nil
	if newest != nil {
		rule.LastDelivery = &AlertRuleLastDelivery{Status: newest.Status, At: newest.CreatedAt}
	}
	return rule
}

// deliveryVisibleLocked reports whether a caller limited to scope, reading with
// the application filter, sees the delivery: one of a live application.
func (s *MemoryStore) deliveryVisibleLocked(delivery AlertDelivery, scope tenancy.Scope, applicationID string) bool {
	return scope.Matches(delivery.ApplicationID, applicationID) && s.applicationLiveLocked(delivery.ApplicationID)
}

func alertDeliveryNewer(a, b AlertDelivery) bool {
	if !a.CreatedAt.Equal(b.CreatedAt) {
		return a.CreatedAt.After(b.CreatedAt)
	}
	return a.ID > b.ID
}

func (s *MemoryStore) ListAlertDeliveries(_ context.Context, queries ...AlertDeliveryQuery) ([]AlertDelivery, error) {
	query := first(queries)
	s.mu.RLock()
	defer s.mu.RUnlock()
	deliveries := make([]AlertDelivery, 0, len(s.alertDeliveries))
	for _, delivery := range s.alertDeliveries {
		if !s.deliveryVisibleLocked(delivery, query.Scope, query.ApplicationID) ||
			query.RuleID != "" && delivery.AlertRuleID != query.RuleID ||
			query.Status != "" && delivery.Status != query.Status {
			continue
		}
		if after := query.After; after != nil && !alertDeliveryNewer(AlertDelivery{CreatedAt: after.CreatedAt, ID: after.ID}, delivery) {
			continue
		}
		if rule, ok := s.alertRules[delivery.AlertRuleID]; !ok || rule.DeletedAt != nil {
			delivery.AlertRuleID = ""
		}
		deliveries = append(deliveries, delivery.copied())
	}
	sort.Slice(deliveries, func(i, j int) bool { return alertDeliveryNewer(deliveries[i], deliveries[j]) })
	if query.Limit > 0 && len(deliveries) > query.Limit {
		deliveries = deliveries[:query.Limit]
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
	due := make([]AlertDelivery, 0, len(s.alertDeliveries))
	for _, delivery := range s.alertDeliveries {
		if delivery.Status == "queued" && !after(delivery.NextAttemptAt, now) && !after(delivery.LeaseUntil, now) {
			due = append(due, delivery)
		}
	}
	sort.Slice(due, func(i, j int) bool { return alertDeliveryNewer(due[j], due[i]) })
	if len(due) > limit {
		due = due[:limit]
	}
	claimed := make([]AlertDelivery, 0, len(due))
	for _, delivery := range due {
		if !s.sendableLocked(delivery) {
			s.cancelLocked(delivery)
			continue
		}
		leaseUntil := now.Add(leaseTTL)
		delivery.ClaimedBy, delivery.LeaseUntil, delivery.DispatchingAt = workerID, &leaseUntil, nil
		s.alertDeliveries[delivery.ID] = delivery
		claimed = append(claimed, delivery.copied())
	}
	return claimed, nil
}

// after reports whether t is set and later than now.
func after(t *time.Time, now time.Time) bool {
	return t != nil && t.After(now)
}

func (s *MemoryStore) BeginAlertDispatch(_ context.Context, workerID string, deliveryID string, sendWithin time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now().UTC()
	delivery, ok := s.alertDeliveries[deliveryID]
	if !ok {
		return ErrLeaseLost
	}
	if !s.sendableLocked(delivery) {
		if delivery.unsent(now) {
			s.cancelLocked(delivery)
		}
		return ErrLeaseLost
	}
	if delivery.Status != "queued" || delivery.ClaimedBy != strings.TrimSpace(workerID) || !after(delivery.LeaseUntil, now) || delivery.DispatchingAt != nil {
		return ErrLeaseLost
	}
	delivery.DispatchingAt = &now
	if until := now.Add(sendWithin); until.After(*delivery.LeaseUntil) {
		delivery.LeaseUntil = &until
	}
	s.alertDeliveries[deliveryID] = delivery
	return nil
}

func (s *MemoryStore) CompleteAlertDelivery(_ context.Context, workerID string, deliveryID string, status string, lastError string, retryAfter time.Duration) (AlertDelivery, error) {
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
	if delivery.Status != "queued" || delivery.ClaimedBy != workerID || !after(delivery.LeaseUntil, now) || delivery.DispatchingAt == nil {
		return AlertDelivery{}, ErrLeaseLost
	}
	delivery.Attempts++
	delivery.LastError, delivery.LastErrorSanitized = strings.TrimSpace(lastError), true
	delivery.ClaimedBy, delivery.LeaseUntil, delivery.DispatchingAt, delivery.NextAttemptAt = "", nil, nil, nil
	switch {
	case status == "delivered":
		delivery.Status, delivery.DeliveredAt = status, &now
	case !s.sendableLocked(delivery):
		delivery.Status = "cancelled"
	case status == "queued":
		retryAt := now.Add(retryAfter)
		delivery.NextAttemptAt = &retryAt
	default:
		delivery.Status = status
	}
	s.alertDeliveries[deliveryID] = delivery
	return delivery.copied(), nil
}

var (
	alertEventTypes = []string{"attack", "hook", "performance", "crash", "error", "dependency"}
	alertSeverities = []string{"critical", "high", "medium", "low"}
)

// PrepareAlertRule normalizes and checks a rule to store. The condition is
// stored text, which this version wrote; every problem is reported at once.
func PrepareAlertRule(input AlertRule, now time.Time) (AlertRule, error) {
	input.LegacyCondition = false
	input.ApplicationID = strings.TrimSpace(input.ApplicationID)
	input.Name = strings.TrimSpace(input.Name)
	input.EventType = strings.ToLower(strings.TrimSpace(input.EventType))
	input.Severity = strings.ToLower(strings.TrimSpace(input.Severity))
	input.Condition = strings.TrimSpace(input.Condition)
	input.Target = strings.TrimSpace(input.Target)
	if input.Condition == "" {
		input.Condition = "true"
	}
	problems := slices.Concat(
		checkAlertName(input.Name), checkAlertDescription(input.Description), checkAlertEventType(input.EventType),
		checkAlertSeverity(input.Severity), checkAlertCondition(input.Condition, false), CheckAlertTarget(input.Target),
	)
	if len(problems) > 0 {
		return AlertRule{}, ValidationError{Fields: problems}
	}
	if input.CreatedAt.IsZero() {
		input.CreatedAt = now
	}
	input.UpdatedAt = now
	return input, nil
}

// Check reports the problems of the members the patch sets.
func (p AlertRulePatch) Check() []FieldError {
	var problems []FieldError
	if p.Name != nil {
		problems = append(problems, checkAlertName(strings.TrimSpace(*p.Name))...)
	}
	if p.Description != nil {
		problems = append(problems, checkAlertDescription(*p.Description)...)
	}
	if p.EventType != nil {
		problems = append(problems, checkAlertEventType(strings.ToLower(strings.TrimSpace(*p.EventType)))...)
	}
	if p.Severity != nil {
		problems = append(problems, checkAlertSeverity(strings.ToLower(strings.TrimSpace(*p.Severity)))...)
	}
	if p.Condition != nil {
		problems = append(problems, checkAlertCondition(strings.TrimSpace(*p.Condition), false)...)
	}
	if p.Target != nil {
		problems = append(problems, CheckAlertTarget(strings.TrimSpace(*p.Target))...)
	}
	return problems
}

// ApplyAlertRulePatch returns current with the patch's members replaced.
// Members the patch leaves out are not checked again, so a rule saved before
// conditions and targets were validated stays editable.
func ApplyAlertRulePatch(current AlertRule, patch AlertRulePatch, now time.Time) (AlertRule, error) {
	if patch == (AlertRulePatch{}) {
		return AlertRule{}, InvalidField("", FieldRequired, "must set at least one member")
	}
	if problems := patch.Check(); len(problems) > 0 {
		return AlertRule{}, ValidationError{Fields: problems}
	}
	if patch.Name != nil {
		current.Name = strings.TrimSpace(*patch.Name)
	}
	if patch.Description != nil {
		current.Description = *patch.Description
	}
	if patch.Enabled != nil {
		current.Enabled = *patch.Enabled
	}
	if patch.EventType != nil {
		current.EventType = strings.ToLower(strings.TrimSpace(*patch.EventType))
	}
	if patch.Severity != nil {
		current.Severity = strings.ToLower(strings.TrimSpace(*patch.Severity))
	}
	if patch.Condition != nil {
		current.Condition, current.LegacyCondition = strings.TrimSpace(*patch.Condition), false
		if current.Condition == "" {
			current.Condition = "true"
		}
	}
	if patch.Target != nil {
		current.Target = strings.TrimSpace(*patch.Target)
	}
	current.UpdatedAt = now
	return current, nil
}

func checkAlertName(name string) []FieldError {
	switch {
	case name == "":
		return []FieldError{{Path: "/name", Code: FieldRequired, Message: "is required"}}
	case utf8.RuneCountInString(name) > 120:
		return []FieldError{{Path: "/name", Code: FieldTooLong, Message: "must be at most 120 characters"}}
	}
	return nil
}

func checkAlertDescription(description string) []FieldError {
	if utf8.RuneCountInString(description) > 500 {
		return []FieldError{{Path: "/description", Code: FieldTooLong, Message: "must be at most 500 characters"}}
	}
	return nil
}

func checkAlertEventType(eventType string) []FieldError {
	switch {
	case eventType == "":
		return []FieldError{{Path: "/event_type", Code: FieldRequired, Message: "is required"}}
	case !slices.Contains(alertEventTypes, eventType):
		return []FieldError{{Path: "/event_type", Code: FieldInvalidFormat, Message: "must be one of " + strings.Join(alertEventTypes, ", ")}}
	}
	return nil
}

func checkAlertSeverity(severity string) []FieldError {
	switch {
	case severity == "":
		return []FieldError{{Path: "/severity", Code: FieldRequired, Message: "is required"}}
	case !slices.Contains(alertSeverities, severity):
		return []FieldError{{Path: "/severity", Code: FieldInvalidFormat, Message: "must be one of " + strings.Join(alertSeverities, ", ")}}
	}
	return nil
}

func checkAlertCondition(stored string, legacy bool) []FieldError {
	var unreadable AlertConditionError
	if _, err := ParseAlertConditions(stored, legacy); errors.As(err, &unreadable) {
		return []FieldError{{Path: "/conditions", Code: FieldInvalidFormat, Message: fmt.Sprintf("clause %d %s", unreadable.Clause, unreadable.Message)}}
	}
	return nil
}

// CheckAlertTarget checks a webhook target a caller submits.
func CheckAlertTarget(target string) []FieldError {
	switch {
	case target == "":
		return []FieldError{{Path: "/target", Code: FieldRequired, Message: "is required"}}
	case utf8.RuneCountInString(target) > 2048:
		return []FieldError{{Path: "/target", Code: FieldTooLong, Message: "must be at most 2048 characters"}}
	}
	if problem := AlertTargetProblem(target); problem != "" {
		return []FieldError{{Path: "/target", Code: FieldInvalidFormat, Message: problem}}
	}
	return nil
}

// AlertTargetProblem says why a webhook target cannot be delivered to, or
// returns "" for an http(s) URL without credentials.
func AlertTargetProblem(target string) string {
	parsed, err := url.Parse(target)
	if err != nil || parsed.Hostname() == "" || parsed.Opaque != "" {
		return "must be an http or https URL"
	}
	if scheme := strings.ToLower(parsed.Scheme); scheme != "http" && scheme != "https" {
		return "must be an http or https URL"
	}
	if parsed.User != nil {
		return "must not contain a user name or password"
	}
	return ""
}

// alertRuleVisible reports whether a caller limited to scope may read the
// rule: its application's, or an organization-wide rule, which every user sees.
func alertRuleVisible(scope tenancy.Scope, rule AlertRule) bool {
	return rule.ApplicationID == "" || scope.Allows(rule.ApplicationID)
}

func alertRuleMatchesQuery(rule AlertRule, query AlertRuleQuery) bool {
	if !alertRuleVisible(query.Scope, rule) {
		return false
	}
	if query.ApplicationID == "" {
		return true
	}
	return rule.ApplicationID == "" || rule.ApplicationID == query.ApplicationID
}

// MatchAlertRule reports whether an event fires the rule: its type, then
// every condition. A condition that cannot be read never fires.
func MatchAlertRule(rule AlertRule, event SecurityEvent) bool {
	if !rule.Enabled || rule.DeletedAt != nil || rule.EventType != event.Type {
		return false
	}
	if rule.ApplicationID != "" && rule.ApplicationID != event.ApplicationID {
		return false
	}
	clauses, err := parseAlertClauses(rule.Condition, rule.LegacyCondition)
	if err != nil {
		return false
	}
	for _, clause := range clauses {
		if !clause.matches(event) {
			return false
		}
	}
	return true
}

// queueAlertDeliveriesLocked queues a delivery of the event for every rule it
// fires, unless its application was deleted meanwhile: an ingest authorized
// before the delete may run after it.
func (s *MemoryStore) queueAlertDeliveriesLocked(event SecurityEvent, now time.Time) {
	if !s.applicationLiveLocked(event.ApplicationID) {
		return
	}
	for _, rule := range s.alertRules {
		if MatchAlertRule(rule, event) {
			delivery := NewAlertDelivery(rule, event, now)
			s.alertDeliveries[delivery.ID] = delivery
		}
	}
}

// alertRuleLiveLocked reports whether a rule is in the store's reads: neither
// it nor its application is deleted. A deleted application's rules stay
// stored, so the deliveries they queued still name them.
func (s *MemoryStore) alertRuleLiveLocked(rule AlertRule) bool {
	return rule.DeletedAt == nil && s.applicationLiveLocked(rule.ApplicationID)
}

// endApplicationAlertingLocked ends a deleted application's alerting, as a
// rule's disable or delete ends the rule's: the rules it owns leave their
// activation, and every delivery that can no longer be sent and has not begun
// to (one a worker claimed included) is cancelled. A send in flight finishes
// and records how it ended. The rules and deliveries stay stored, hidden from
// every read, as in Postgres (see endApplicationAlerting there).
func (s *MemoryStore) endApplicationAlertingLocked(appID string) {
	for id, rule := range s.alertRules {
		if rule.ApplicationID == appID && rule.DeletedAt == nil {
			rule.Activation++
			s.alertRules[id] = rule
		}
	}
	now := s.now().UTC()
	for _, delivery := range s.alertDeliveries {
		if delivery.unsent(now) && !s.sendableLocked(delivery) {
			s.cancelLocked(delivery)
		}
	}
}

// applicationLiveLocked reports whether an application exists; "" is the
// organization itself.
func (s *MemoryStore) applicationLiveLocked(applicationID string) bool {
	_, ok := s.applications[applicationID]
	return applicationID == "" || ok
}

// NewAlertDelivery is the delivery of an event that fired the rule, with the
// rule's owner and activation as they are at queue time.
func NewAlertDelivery(rule AlertRule, event SecurityEvent, now time.Time) AlertDelivery {
	return AlertDelivery{
		ID:                NewID("adl"),
		ApplicationID:     event.ApplicationID,
		AlertRuleID:       rule.ID,
		AlertRuleName:     rule.Name,
		EventID:           event.ID,
		EventType:         event.Type,
		Severity:          rule.Severity,
		Target:            rule.Target,
		Status:            "queued",
		CreatedAt:         now,
		RuleApplicationID: rule.ApplicationID,
		RuleActivation:    rule.Activation,
	}
}
