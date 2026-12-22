package httpapi

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"regexp"
	"slices"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/generated"
	"github.com/ohmyrasp/control-plane/internal/tenancy"
)

const defaultAlertDeliveryPageSize = 50

func (s *strictServer) ListAlertRules(ctx context.Context, request generated.ListAlertRulesRequestObject) (generated.ListAlertRulesResponseObject, error) {
	rules, err := s.server.store.ListAlertRules(ctx, control.AlertRuleQuery{
		Scope:         tenancy.FromContext(ctx),
		ApplicationID: stringFromPointer(request.Params.ApplicationId),
	})
	if err != nil {
		return nil, err
	}
	access := alertTargetAccessOf(ctx)
	items := make([]generated.AlertRule, len(rules))
	for i, rule := range rules {
		items[i] = openAPIAlertRule(rule, access)
	}
	return generated.ListAlertRules200JSONResponse{Items: items}, nil
}

func (s *strictServer) CreateAlertRule(ctx context.Context, request generated.CreateAlertRuleRequestObject) (generated.CreateAlertRuleResponseObject, error) {
	body := request.Body
	if body == nil {
		return nil, control.ErrInvalid
	}
	var problems []control.FieldError
	if body.Conditions == nil {
		problems = append(problems, control.FieldError{Path: "/conditions", Code: control.FieldRequired, Message: "is required"})
	}
	condition, conditionProblems := control.CompileAlertConditions(alertConditions(body.Conditions))
	rule := control.AlertRule{
		ApplicationID: stringFromPointer(body.ApplicationId),
		Name:          body.Name,
		Description:   stringFromPointer(body.Description),
		Enabled:       body.Enabled,
		EventType:     string(body.EventType),
		Severity:      string(body.Severity),
		Condition:     condition,
		Target:        body.Target,
	}
	_, err := control.PrepareAlertRule(rule, s.server.now())
	if err := mergeFieldProblems(err, append(problems, conditionProblems...)); err != nil {
		return nil, err
	}
	created, err := s.server.store.CreateAlertRule(ctx, rule)
	if err != nil {
		return nil, err
	}
	return generated.CreateAlertRule201JSONResponse(alertRuleBody(ctx, created)), nil
}

func (s *strictServer) GetAlertRule(ctx context.Context, request generated.GetAlertRuleRequestObject) (generated.GetAlertRuleResponseObject, error) {
	rule, err := s.server.store.GetAlertRule(ctx, request.AlertRuleID)
	if err != nil {
		return nil, err
	}
	return generated.GetAlertRule200JSONResponse(alertRuleBody(ctx, rule)), nil
}

func (s *strictServer) UpdateAlertRule(ctx context.Context, request generated.UpdateAlertRuleRequestObject) (generated.UpdateAlertRuleResponseObject, error) {
	body := request.Body
	if body == nil {
		return nil, control.ErrInvalid
	}
	patch := control.AlertRulePatch{Name: body.Name, Description: body.Description, Enabled: body.Enabled, Target: body.Target}
	if body.EventType != nil {
		patch.EventType = (*string)(body.EventType)
	}
	if body.Severity != nil {
		patch.Severity = (*string)(body.Severity)
	}
	var conditionProblems []control.FieldError
	if body.Conditions != nil {
		var condition string
		condition, conditionProblems = control.CompileAlertConditions(alertConditions(*body.Conditions))
		patch.Condition = &condition
	}
	if patch.Empty() {
		return nil, control.InvalidField("", control.FieldRequired, "must set at least one member")
	}
	if err := mergeFieldProblems(nil, append(patch.Check(), conditionProblems...)); err != nil {
		return nil, err
	}
	patch.ExpectedRevision = body.ExpectedRevision
	updated, err := s.server.store.UpdateAlertRule(ctx, request.AlertRuleID, patch)
	if err != nil {
		return nil, err
	}
	return generated.UpdateAlertRule200JSONResponse(alertRuleBody(ctx, updated)), nil
}

func (s *strictServer) DeleteAlertRule(ctx context.Context, request generated.DeleteAlertRuleRequestObject) (generated.DeleteAlertRuleResponseObject, error) {
	if err := s.server.store.DeleteAlertRule(ctx, request.AlertRuleID); err != nil {
		return nil, err
	}
	return generated.DeleteAlertRule204Response{}, nil
}

// TestAlertTarget sends a sample notification through the same restricted
// transport as deliveries and reports what came back. It stores no delivery.
func (s *strictServer) TestAlertTarget(ctx context.Context, request generated.TestAlertTargetRequestObject) (generated.TestAlertTargetResponseObject, error) {
	if request.Body == nil {
		return nil, control.ErrInvalid
	}
	target := request.Body.Target
	if problems := control.CheckAlertTarget(target); len(problems) > 0 {
		return nil, control.ValidationError{Fields: problems}
	}
	if err := s.server.store.RecordAuditLog(ctx, control.AuditAlertTargetTest, redactWebhookTarget(target), nil); err != nil {
		return nil, err
	}
	started := time.Now()
	status, err := s.server.webhook.SendTest(ctx, target, s.server.now())
	result := generated.AlertTargetTestResult{Delivered: err == nil, DurationMs: int(time.Since(started).Milliseconds())}
	if status > 0 {
		result.StatusCode = &status
	}
	if err != nil {
		reason := err.Error()
		result.Error = &reason
	}
	return generated.TestAlertTarget200JSONResponse(result), nil
}

func (s *strictServer) ListAlertDeliveries(ctx context.Context, request generated.ListAlertDeliveriesRequestObject) (generated.ListAlertDeliveriesResponseObject, error) {
	params := request.Params
	filter := alertDeliveryFilter{
		Application: stringFromPointer(params.ApplicationId),
		Rule:        stringFromPointer(params.RuleId),
	}
	if params.Status != nil {
		if !params.Status.Valid() {
			return nil, control.InvalidField("/status", control.FieldInvalidFormat, "must be one of queued, delivered, failed, cancelled")
		}
		filter.Status = string(*params.Status)
	}
	limit := defaultAlertDeliveryPageSize
	if params.Limit != nil {
		if limit = *params.Limit; limit < 1 || limit > 200 {
			return nil, control.InvalidField("/limit", control.FieldOutOfRange, "must be between 1 and 200")
		}
	}
	query := control.AlertDeliveryQuery{
		Scope: tenancy.FromContext(ctx), ApplicationID: filter.Application, RuleID: filter.Rule, Status: filter.Status, Limit: limit + 1,
	}
	if params.Cursor != nil && *params.Cursor != "" {
		after, err := filter.decodeCursor(*params.Cursor)
		if err != nil {
			return nil, err
		}
		query.After = &after
	}
	deliveries, err := s.server.store.ListAlertDeliveries(ctx, query)
	if err != nil {
		return nil, err
	}
	page := generated.AlertDeliveryPage{Items: []generated.AlertDelivery{}}
	if len(deliveries) > limit {
		deliveries = deliveries[:limit]
		cursor := filter.encodeCursor(deliveries[limit-1])
		page.NextCursor = &cursor
	}
	access := alertTargetAccessOf(ctx)
	readsEvents := userHasPermission(userFromContext(ctx), permissionReadEvents)
	for _, delivery := range deliveries {
		item := openAPIAlertDelivery(delivery, access)
		if readsEvents {
			item.Event = &generated.AlertDeliveryEvent{
				Message:    delivery.Event.Message,
				Severity:   generated.EventSeverity(delivery.Event.Severity),
				OccurredAt: delivery.Event.OccurredAt.Time(),
				Hook:       presentString(delivery.Event.Hook),
				Algorithm:  presentString(delivery.Event.Algorithm),
			}
		}
		page.Items = append(page.Items, item)
	}
	return generated.ListAlertDeliveries200JSONResponse(page), nil
}

// alertDeliveryFilter is the filter set a cursor is bound to, so a cursor
// cannot page through another list than the one it came from.
type alertDeliveryFilter struct {
	Application string `json:"a"`
	Rule        string `json:"r"`
	Status      string `json:"s"`
}

type alertDeliveryCursor struct {
	Version int                 `json:"v"`
	At      time.Time           `json:"t"`
	ID      string              `json:"id"`
	Filter  alertDeliveryFilter `json:"f"`
}

func (f alertDeliveryFilter) encodeCursor(last control.AlertDelivery) string {
	raw, _ := json.Marshal(alertDeliveryCursor{Version: 1, At: last.CreatedAt.UTC(), ID: last.ID, Filter: f})
	return base64.RawURLEncoding.EncodeToString(raw)
}

func (f alertDeliveryFilter) decodeCursor(cursor string) (control.AlertDeliveryPosition, error) {
	var decoded alertDeliveryCursor
	raw, err := base64.RawURLEncoding.DecodeString(cursor)
	if err == nil {
		err = json.Unmarshal(raw, &decoded)
	}
	if err != nil || decoded.Version != 1 || decoded.ID == "" {
		return control.AlertDeliveryPosition{}, control.InvalidField("/cursor", control.FieldInvalidFormat, "is not a cursor this list returned")
	}
	if decoded.Filter != f {
		return control.AlertDeliveryPosition{}, control.InvalidField("/cursor", control.FieldInvalidFormat, "belongs to a list with other filters")
	}
	return control.AlertDeliveryPosition{CreatedAt: decoded.At, ID: decoded.ID}, nil
}

func alertConditions(inputs []generated.AlertConditionInput) []control.AlertCondition {
	conditions := make([]control.AlertCondition, len(inputs))
	for i, input := range inputs {
		conditions[i] = control.AlertCondition{Field: string(input.Field), Operator: string(input.Operator), Value: input.Value}
	}
	return conditions
}

// mergeFieldProblems joins the problems a validator found with extra ones
// into one validation error, nil when there are none. A failure that is not
// a validation error is returned as it is.
func mergeFieldProblems(err error, extra []control.FieldError) error {
	var validation control.ValidationError
	switch {
	case err == nil:
	case errors.As(err, &validation):
	default:
		return err
	}
	fields := slices.Concat(extra, validation.Fields)
	if len(fields) == 0 {
		return nil
	}
	return control.ValidationError{Fields: fields}
}

// alertRuleBody is the rule as the caller of ctx sees it.
func alertRuleBody(ctx context.Context, rule control.AlertRule) generated.AlertRule {
	return openAPIAlertRule(rule, alertTargetAccessOf(ctx))
}

func openAPIAlertRule(rule control.AlertRule, access alertTargetAccess) generated.AlertRule {
	result := generated.AlertRule{
		Revision:    rule.Revision,
		Id:          rule.ID,
		Name:        rule.Name,
		Description: rule.Description,
		Enabled:     rule.Enabled,
		EventType:   generated.AlertEventType(rule.EventType),
		Severity:    generated.VulnerabilitySeverity(rule.Severity),
		Conditions:  []generated.AlertCondition{},
		Target:      access.target(rule.Target, rule.ApplicationID),
		CreatedAt:   rule.CreatedAt,
		UpdatedAt:   rule.UpdatedAt,
	}
	if rule.ApplicationID != "" {
		result.ApplicationId = &rule.ApplicationID
	}
	conditions, err := control.ParseAlertConditions(rule.Condition, rule.LegacyCondition)
	if err != nil {
		message := err.Error()
		raw := rule.Condition
		result.ConditionError, result.RawCondition = &message, &raw
	}
	for _, condition := range conditions {
		result.Conditions = append(result.Conditions, generated.AlertCondition{
			Field: generated.AlertConditionField(condition.Field), Operator: generated.AlertConditionOperator(condition.Operator), Value: condition.Value,
		})
	}
	if problem := control.AlertTargetProblem(rule.Target); problem != "" {
		message := "The target " + problem + "."
		result.TargetError = &message
	}
	if last := rule.LastDelivery; last != nil {
		result.LastDelivery = &struct {
			At     time.Time                     `json:"at"`
			Status generated.AlertDeliveryStatus `json:"status"`
		}{At: last.At, Status: generated.AlertDeliveryStatus(last.Status)}
	}
	return result
}

func openAPIAlertDelivery(delivery control.AlertDelivery, access alertTargetAccess) generated.AlertDelivery {
	result := generated.AlertDelivery{
		Id:              delivery.ID,
		ApplicationName: presentString(delivery.ApplicationName),
		AlertRuleName:   delivery.AlertRuleName,
		Attempts:        delivery.Attempts,
		CreatedAt:       delivery.CreatedAt,
		DeliveredAt:     delivery.DeliveredAt,
		EventId:         delivery.EventID,
		EventType:       generated.AlertEventType(delivery.EventType),
		Severity:        generated.VulnerabilitySeverity(delivery.Severity),
		Status:          generated.AlertDeliveryStatus(delivery.Status),
		Target:          access.target(delivery.Target, delivery.RuleApplicationID),
	}
	if delivery.ApplicationID != "" {
		result.ApplicationId = &delivery.ApplicationID
	}
	if delivery.AlertRuleID != "" {
		result.AlertRuleId = &delivery.AlertRuleID
	}
	if delivery.LastError != "" {
		if access.mayReadError(delivery) {
			result.LastError = &delivery.LastError
		} else {
			withheld := true
			result.LastErrorWithheld = &withheld
		}
	}
	return result
}

// alertTargetAccess is who is looking at alert rules and deliveries. Webhook
// URLs often carry a secret in the path or query, so only a caller who may
// manage alert rules and whose scope allows the rule's application sees one in
// full; a rule of every application therefore needs unrestricted access. A
// delivery follows the owner its rule had when it queued the delivery.
type alertTargetAccess struct {
	canManage bool
	scope     tenancy.Scope
}

func alertTargetAccessOf(ctx context.Context) alertTargetAccess {
	return alertTargetAccess{canManage: userHasPermission(userFromContext(ctx), permissionManageAlertRules), scope: tenancy.FromContext(ctx)}
}

// full reports whether the caller sees the target of a rule of ruleApplicationID
// ("" for a rule of every application).
func (a alertTargetAccess) full(ruleApplicationID string) bool {
	return a.canManage && a.scope.Allows(ruleApplicationID)
}

// target is the target as the caller may see it: scheme://host/… when not in full.
func (a alertTargetAccess) target(target string, ruleApplicationID string) string {
	if a.full(ruleApplicationID) {
		return target
	}
	return redactWebhookTarget(target)
}

// mayReadError reports whether the caller may read a delivery's error. This
// version's worker names the target by scheme and host only. An error an
// earlier version recorded can hold the whole target URL, in any spelling, so
// a caller who may not see the target reads one only if it is a fixed text of
// historicalPlainDeliveryError.
func (a alertTargetAccess) mayReadError(delivery control.AlertDelivery) bool {
	return a.full(delivery.RuleApplicationID) || delivery.LastErrorSanitized || historicalPlainDeliveryError.MatchString(delivery.LastError)
}

// historicalPlainDeliveryError matches the only errors released workers
// (fce58a15 to 47750d5e) recorded that hold nothing of the target: the fixed
// texts of an HTTP status, a refused redirect and an unusable target. Every
// other error they recorded quotes the target's URL, host, address or scheme,
// so none of those can match.
var historicalPlainDeliveryError = regexp.MustCompile(`^(?:webhook returned HTTP \d{1,3}|webhook redirect blocked \(HTTP 3\d\d\)|alert target must be an http or https webhook URL)$`)

func redactWebhookTarget(target string) string {
	parsed, err := url.Parse(target)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return "…"
	}
	return parsed.Scheme + "://" + parsed.Host + "/…"
}
