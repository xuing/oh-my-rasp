package control

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/ohmyrasp/control-plane/internal/tenancy"
)

// The vocabulary the console contract uses for events. Stored rows keep what
// an agent reported; every read maps it onto these words.
var (
	EventTypes      = []string{"attack", "hook", "performance", "crash", "error"}
	EventSeverities = []string{"critical", "high", "medium", "low", "info", "unknown"}
	EventActions    = []string{"blocked", "logged", "unknown"}
)

// EventSeverityAliases maps a reported severity, lowercased and without
// surrounding spaces, to the severity it reads as; anything else reads as
// "unknown". Postgres renders the same table as SQL, so filters, counts and
// responses agree in both stores.
var EventSeverityAliases = map[string]string{
	"critical": "critical", "fatal": "critical",
	"high": "high", "error": "high",
	"medium": "medium", "warning": "medium", "warn": "medium",
	"low": "low", "notice": "low",
	"info": "info", "debug": "info",
}

// EventActionAliases maps the action attribute an agent reported, folded by
// asciiLowerTrim, to the action it reads as; anything else, or none, reads as
// "unknown". Postgres renders the same table and fold as SQL, so the event
// list, its filters and facets, and the overview's counts classify alike.
var EventActionAliases = map[string]string{
	"block": "blocked", "blocked": "blocked",
	"log": "logged", "logged": "logged",
}

const eventUnknown = "unknown"

// NormalizeEventSeverity is the severity a reported one reads as. Ingest
// stores what it returns, so reads, filters, counts, alerts and exports all
// see one severity.
func NormalizeEventSeverity(reported string) string {
	if severity, ok := EventSeverityAliases[strings.ToLower(strings.TrimSpace(reported))]; ok {
		return severity
	}
	return eventUnknown
}

var (
	// eventTimeEarliest and eventTimeLatest bound the times an event can
	// occur at as stores keep them: in UTC to the microsecond, after the zero
	// time (which a report leaves for "now") and within the years RFC 3339
	// writes.
	eventTimeEarliest = time.Time{}.Add(time.Microsecond)
	eventTimeLatest   = time.Date(9999, 12, 31, 23, 59, 59, 999_999_000, time.UTC)
)

// EventTimeOf is the time a store keeps for an event reported at reported:
// now when none was reported, in UTC to the microsecond.
func EventTimeOf(reported time.Time, now time.Time) (time.Time, error) {
	if reported.IsZero() {
		reported = now
	}
	at := reported.UTC().Truncate(time.Microsecond)
	if at.Before(eventTimeEarliest) || at.After(eventTimeLatest) {
		return time.Time{}, InvalidField("/occurred_at", FieldOutOfRange, "must be after 0001-01-01T00:00:00Z and before the year 10000")
	}
	return at, nil
}

// IngestedEvent is the event a store keeps for a reported one. It takes only
// the members a report may set: the server's own (deletion, purge, agent
// details) start empty. The severity is kept as reported and read once, into
// the severity every reader uses; the time is EventTimeOf; attributes are
// copied through JSON, as Postgres keeps them. ID is the reported one, for
// the store to scope or replace.
func IngestedEvent(reported SecurityEvent, now time.Time) (SecurityEvent, error) {
	at, err := EventTimeOf(reported.OccurredAt, now)
	if err != nil {
		return SecurityEvent{}, err
	}
	attributes, err := canonicalEventAttributes(reported.Attributes)
	if err != nil {
		return SecurityEvent{}, err
	}
	return SecurityEvent{
		ID:               reported.ID,
		Type:             reported.Type,
		ApplicationID:    reported.ApplicationID,
		EnvironmentID:    reported.EnvironmentID,
		AgentID:          reported.AgentID,
		PolicyID:         reported.PolicyID,
		PolicyVersion:    reported.PolicyVersion,
		Hook:             reported.Hook,
		Algorithm:        reported.Algorithm,
		Severity:         NormalizeEventSeverity(reported.Severity),
		ReportedSeverity: reported.Severity,
		Message:          reported.Message,
		OccurredAt:       at,
		Attributes:       attributes,
	}, nil
}

// EventAction is the action an event's attributes report.
func EventAction(attributes map[string]any) string {
	reported, _ := attributes["action"].(string)
	return EventActionClass(reported)
}

// EventActionClass is the action a reported one reads as: blocked, logged or
// unknown, ignoring ASCII case and the control characters and spaces around
// it, as agents' rule ids are read.
func EventActionClass(reported string) string {
	if action, ok := EventActionAliases[asciiLowerTrim(reported)]; ok {
		return action
	}
	return eventUnknown
}

// EventRequest is the request an event was detected in, when the agent
// reported one.
type EventRequest struct {
	Method, URI, Query string
}

// EventRequestOf reads the request from the daemon's dotted attributes
// ("request.uri") or from a nested "request" object other producers send.
func EventRequestOf(attributes map[string]any) EventRequest {
	return EventRequest{
		Method: requestAttribute(attributes, "method"),
		URI:    requestAttribute(attributes, "uri"),
		Query:  requestAttribute(attributes, "query"),
	}
}

func requestAttribute(attributes map[string]any, name string) string {
	if value, ok := attributes["request."+name].(string); ok {
		return value
	}
	nested, _ := attributes["request"].(map[string]any)
	value, _ := nested[name].(string)
	return value
}

// EventConfidence is the detection confidence an agent reported, when it is
// a whole number from 0 to 100.
func EventConfidence(attributes map[string]any) (int, bool) {
	confidence, ok := wholeNumber(attributes["confidence"])
	return confidence, ok && confidence >= 0 && confidence <= 100
}

// EventLatencyMicros is the in-hook detection latency an agent reported, when
// it is a whole number that is not negative.
func EventLatencyMicros(attributes map[string]any) (int, bool) {
	latency, ok := wholeNumber(attributes["latency_us"])
	return latency, ok && latency >= 0
}

func wholeNumber(value any) (int, bool) {
	switch number := value.(type) {
	case float64:
		if number == math.Trunc(number) && math.Abs(number) <= 1<<53 {
			return int(number), true
		}
	case int:
		return number, true
	case int64:
		return int(number), true
	}
	return 0, false
}

// EventAgent is the agent that reported an event, as browsing names it.
type EventAgent struct {
	ID, Hostname, Alias string
}

// DisplayName is the agent's alias, else its hostname, else its id.
func (a EventAgent) DisplayName() string {
	for _, name := range []string{a.Alias, a.Hostname} {
		if strings.TrimSpace(name) != "" {
			return name
		}
	}
	return a.ID
}

// EventDeleter is the user who moved an event to the recycle bin, as recorded
// then: their id and email, which neither a rename nor the user's deletion
// changes.
type EventDeleter struct {
	UserID, Email string
}

// EventFilter selects events to browse. Values of one list match any of them;
// every member that is set applies. The zero value selects every live event
// (outside the recycle bin) of the caller's applications.
type EventFilter struct {
	ApplicationID string
	EnvironmentID string
	AgentID       string
	PolicyID      string
	Types         []string
	Severities    []string
	Actions       []string
	Hook          string
	Algorithm     string
	// Search matches the message or the request URI, ignoring case.
	Search string
	// From and To bound occurred_at to [From, To); zero is unbounded.
	From time.Time
	To   time.Time
	// Deleted selects the recycle bin instead of the live list.
	Deleted bool
}

const (
	DefaultEventPageSize = 50
	MaxEventPageSize     = 200
	maxEventFilterText   = 200
	maxEventCursorLength = 512
	maxEventBatchSize    = 500
)

// Normalize enforces the contract's limits on f and returns it in canonical
// form (lists sorted without repeats, bounds in UTC ceiled to the microsecond
// stored events keep), so equal filters select, compare and bind cursors
// alike. Both bounds are ceiled: over microsecond timestamps, [from, to)
// holds the same events whether a bound is written with its sub-microsecond
// remainder or rounded up past it.
func (f EventFilter) Normalize() (EventFilter, error) {
	var fields []FieldError
	f.Types, fields = vocabularyList(fields, "/type", f.Types, EventTypes)
	f.Severities, fields = vocabularyList(fields, "/severity", f.Severities, EventSeverities)
	f.Actions, fields = vocabularyList(fields, "/action", f.Actions, EventActions)
	for _, text := range []struct{ path, value string }{{"/hook", f.Hook}, {"/algorithm", f.Algorithm}, {"/q", f.Search}} {
		if utf8.RuneCountInString(text.value) > maxEventFilterText {
			fields = append(fields, FieldError{Path: text.path, Code: FieldTooLong, Message: fmt.Sprintf("must be at most %d characters", maxEventFilterText)})
		}
	}
	if len(fields) > 0 {
		return EventFilter{}, ValidationError{Fields: fields}
	}
	f.Search = strings.TrimSpace(f.Search)
	f.From, f.To = ceilToMicrosecond(f.From), ceilToMicrosecond(f.To)
	for _, bound := range []struct {
		path string
		at   time.Time
	}{{"/from", f.From}, {"/to", f.To}} {
		if !bound.at.IsZero() && (bound.at.Before(eventBoundEarliest) || bound.at.After(eventBoundLatest)) {
			fields = append(fields, FieldError{Path: bound.path, Code: FieldOutOfRange, Message: "must be from the year 0 to the start of the year 10000"})
		}
	}
	if len(fields) > 0 {
		return EventFilter{}, ValidationError{Fields: fields}
	}
	return f, nil
}

var (
	// eventBoundEarliest and eventBoundLatest bound a list's time bounds,
	// once in UTC and ceiled: wide enough for any RFC 3339 time in any
	// offset, and so for every event time.
	eventBoundEarliest = time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC)
	eventBoundLatest   = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)
)

// ceilToMicrosecond is at in UTC at the next whole microsecond, at itself if
// it is on one; a zero time stays zero.
func ceilToMicrosecond(at time.Time) time.Time {
	if at.IsZero() {
		return at
	}
	at = at.UTC()
	if floor := at.Truncate(time.Microsecond); !floor.Equal(at) {
		return floor.Add(time.Microsecond)
	}
	return at
}

// vocabularyList checks a multi-valued filter against the words the contract
// allows (the contract caps a list at one entry per word).
func vocabularyList(fields []FieldError, path string, values []string, vocabulary []string) ([]string, []FieldError) {
	if len(values) > len(vocabulary) {
		return nil, append(fields, FieldError{Path: path, Code: FieldTooLong, Message: fmt.Sprintf("must list at most %d values", len(vocabulary))})
	}
	for i, value := range values {
		if !slices.Contains(vocabulary, value) {
			fields = append(fields, FieldError{Path: fmt.Sprintf("%s/%d", path, i), Code: FieldInvalidFormat, Message: "must be one of " + strings.Join(vocabulary, ", ")})
		}
	}
	if len(values) == 0 {
		return nil, fields
	}
	return slices.Compact(slices.Sorted(slices.Values(values))), fields
}

// Matches reports whether f selects event for a caller limited to scope.
// Purged events match no filter.
func (f EventFilter) Matches(scope tenancy.Scope, event SecurityEvent) bool {
	if event.PurgedAt != nil || (event.DeletedAt != nil) != f.Deleted || !scope.Allows(event.ApplicationID) {
		return false
	}
	equal := func(want, got string) bool { return want == "" || want == got }
	anyOf := func(want []string, got string) bool { return len(want) == 0 || slices.Contains(want, got) }
	return equal(f.ApplicationID, event.ApplicationID) && equal(f.EnvironmentID, event.EnvironmentID) &&
		equal(f.AgentID, event.AgentID) && equal(f.PolicyID, event.PolicyID) &&
		equal(f.Hook, event.Hook) && equal(f.Algorithm, event.Algorithm) &&
		anyOf(f.Types, event.Type) && anyOf(f.Severities, event.Severity) &&
		anyOf(f.Actions, EventAction(event.Attributes)) &&
		(f.Search == "" || containsFold(event.Message, f.Search) || containsFold(EventRequestOf(event.Attributes).URI, f.Search)) &&
		(f.From.IsZero() || !event.OccurredAt.Before(f.From)) && (f.To.IsZero() || event.OccurredAt.Before(f.To))
}

func containsFold(text string, part string) bool {
	return strings.Contains(strings.ToLower(text), strings.ToLower(part))
}

// EventPageSize is the page size a list request asks for, defaulted.
func EventPageSize(limit *int) (int, error) {
	if limit == nil {
		return DefaultEventPageSize, nil
	}
	if *limit < 1 || *limit > MaxEventPageSize {
		return 0, InvalidField("/limit", FieldOutOfRange, fmt.Sprintf("must be from 1 to %d", MaxEventPageSize))
	}
	return *limit, nil
}

// EventCursor is a position in a list of events: the last event of a page.
type EventCursor struct {
	OccurredAt time.Time
	ID         string
}

// CompareEventsNewestFirst orders events the way every list shows them:
// newest first, then by id compared byte by byte (Postgres COLLATE "C").
func CompareEventsNewestFirst(a, b SecurityEvent) int {
	if order := b.OccurredAt.Compare(a.OccurredAt); order != 0 {
		return order
	}
	return strings.Compare(b.ID, a.ID)
}

// Precedes reports whether event comes after the cursor's position in a list.
func (c EventCursor) Precedes(event SecurityEvent) bool {
	return CompareEventsNewestFirst(SecurityEvent{OccurredAt: c.OccurredAt, ID: c.ID}, event) < 0
}

// eventCursorToken is what an opaque cursor carries: its format version, the
// position (occurred_at in Unix microseconds, the precision both stores keep)
// and a digest of the filter it continues. Pointers tell a missing member
// from a zero one.
type eventCursorToken struct {
	Version *int    `json:"v"`
	At      *int64  `json:"t"`
	ID      *string `json:"id"`
	Filter  *string `json:"f"`
}

const eventCursorVersion = 1

// Encode renders the cursor for a list selected by f, which must be
// normalized. A cursor names the position of a stored event, so its time is
// one EventTimeOf keeps.
func (c EventCursor) Encode(f EventFilter) string {
	version, at, id, digest := eventCursorVersion, c.OccurredAt.UnixMicro(), c.ID, f.digest()
	// Integers and strings always marshal.
	token, _ := json.Marshal(eventCursorToken{Version: &version, At: &at, ID: &id, Filter: &digest})
	return base64.RawURLEncoding.EncodeToString(token)
}

// DecodeEventCursor reads a cursor for a list selected by f, which must be
// normalized, and checks every member it decodes. A cursor is not signed: the
// position is only where the list continues, and the filters and the caller's
// scope bound what the continuation shows, so forging one grants nothing the
// filters do not already allow. A cursor made for other filters is refused:
// it names a position in another list.
func DecodeEventCursor(cursor string, f EventFilter) (EventCursor, error) {
	if len(cursor) > maxEventCursorLength {
		return EventCursor{}, InvalidField("/cursor", FieldTooLong, fmt.Sprintf("must be at most %d characters", maxEventCursorLength))
	}
	invalid := InvalidField("/cursor", FieldInvalidFormat, "is not a valid cursor")
	raw, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil {
		return EventCursor{}, invalid
	}
	var token eventCursorToken
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&token) != nil || decoder.Decode(&struct{}{}) != io.EOF ||
		token.Version == nil || *token.Version != eventCursorVersion ||
		token.At == nil || *token.At < eventTimeEarliest.UnixMicro() || *token.At > eventTimeLatest.UnixMicro() ||
		token.ID == nil || *token.ID == "" || !utf8.ValidString(*token.ID) || strings.ContainsRune(*token.ID, 0) ||
		token.Filter == nil {
		return EventCursor{}, invalid
	}
	if *token.Filter != f.digest() {
		return EventCursor{}, InvalidField("/cursor", FieldNotAllowed, "continues a list with other filters; start again from the first page")
	}
	return EventCursor{OccurredAt: time.UnixMicro(*token.At).UTC(), ID: *token.ID}, nil
}

// digest identifies a normalized filter. Its bounds count in Unix
// microseconds, which cover every bound Normalize accepts; text and integers
// always marshal.
func (f EventFilter) digest() string {
	type canonicalFilter struct {
		EventFilter
		From, To int64
	}
	micros := func(at time.Time) int64 {
		if at.IsZero() {
			return 0
		}
		return at.UnixMicro()
	}
	canonical, _ := json.Marshal(canonicalFilter{EventFilter: f, From: micros(f.From), To: micros(f.To)})
	sum := sha256.Sum256(canonical)
	return base64.RawURLEncoding.EncodeToString(sum[:12])
}

// EventPage is one page of a list.
type EventPage struct {
	Items []SecurityEvent
	// Next is the position after the last item; nil on the last page.
	Next *EventCursor
}

// MaxEventHookFacets is how many hooks EventFacets counts.
const MaxEventHookFacets = 20

// EventFacets counts the events a filter selects: in total and by type,
// severity and action, and by the MaxEventHookFacets busiest hooks (the most
// events first, ties by hook compared byte by byte). Events without a hook
// are not counted by hook.
type EventFacets struct {
	Total      int
	Types      map[string]int
	Severities map[string]int
	Actions    map[string]int
	Hooks      map[string]int
}

// ValidateEventIDs enforces the contract's limits on a batch of event ids.
func ValidateEventIDs(ids []string) error {
	switch {
	case len(ids) == 0:
		return InvalidField("/ids", FieldTooShort, "must list at least one id")
	case len(ids) > maxEventBatchSize:
		return InvalidField("/ids", FieldTooLong, fmt.Sprintf("must list at most %d ids", maxEventBatchSize))
	}
	var fields []FieldError
	seen := make(map[string]bool, len(ids))
	for i, id := range ids {
		path := fmt.Sprintf("/ids/%d", i)
		switch {
		case id == "":
			fields = append(fields, FieldError{Path: path, Code: FieldTooShort, Message: "must not be empty"})
		case seen[id]:
			fields = append(fields, FieldError{Path: path, Code: FieldInvalid, Message: "repeats an earlier id"})
		}
		seen[id] = true
	}
	if len(fields) > 0 {
		return ValidationError{Fields: fields}
	}
	return nil
}

// JudgeEventBatch decides whether actor may change the events eventIDs name,
// judged as both are now, under the locks of the store's change: owners maps
// each event the store resolved, under the lock of its application, to that
// application. The edge authorized the request on the actor and events as
// they were then. An actor who may no longer manage events is refused. Any
// event that is unresolved or outside the applications the actor may see
// refuses the whole batch: as forbidden for an actor who may not see every
// application, so that the answer does not tell which ids exist, and
// otherwise as ids that name no event. Events in a state the change does not
// apply to are the change's to skip.
func JudgeEventBatch(actor User, eventIDs []string, owners map[string]string) error {
	if !actor.CanManageEvents() {
		return ErrForbidden
	}
	var unresolved ValidationError
	scope := actor.EntitlementScope()
	for i, id := range eventIDs {
		owner, ok := owners[id]
		if !scope.IsAll() && (!ok || !scope.Allows(owner)) {
			return ErrForbidden
		}
		if !ok {
			unresolved.Fields = append(unresolved.Fields, FieldError{Path: fmt.Sprintf("/ids/%d", i), Code: FieldNotFound, Message: "does not name an event"})
		}
	}
	if len(unresolved.Fields) > 0 {
		return unresolved
	}
	return nil
}
