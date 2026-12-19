package control

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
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

// EventActionAliases maps the action attribute an agent reported to the
// action it reads as; anything else, or none, reads as "unknown".
var EventActionAliases = map[string]string{"block": "blocked", "log": "logged"}

const eventUnknown = "unknown"

// NormalizeEventSeverity is the severity a reported one reads as. Ingest,
// reads, filters and alert conditions all go through it, so an event is the
// same severity everywhere.
func NormalizeEventSeverity(reported string) string {
	if severity, ok := EventSeverityAliases[strings.ToLower(strings.Trim(reported, " "))]; ok {
		return severity
	}
	return eventUnknown
}

// EventAction is the action an event's attributes report.
func EventAction(attributes map[string]any) string {
	reported, _ := attributes["action"].(string)
	if action, ok := EventActionAliases[reported]; ok {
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

// EventDeleter is the user who moved an event to the recycle bin. UserID is
// empty once that user is deleted; Email is their current one, or the one
// captured when they deleted the event.
type EventDeleter struct {
	UserID, Name, Email string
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
	return f, nil
}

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
		anyOf(f.Types, event.Type) && anyOf(f.Severities, NormalizeEventSeverity(event.Severity)) &&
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

var (
	// eventCursorEarliest and eventCursorLatest bound the positions a cursor
	// can name: the years events can be reported in, the zero time excluded.
	eventCursorEarliest = time.Date(1, 1, 2, 0, 0, 0, 0, time.UTC).UnixMicro()
	eventCursorLatest   = time.Date(9999, 12, 31, 23, 59, 59, 999_999_000, time.UTC).UnixMicro()
)

// Encode renders the cursor for a list selected by f, which must be
// normalized.
func (c EventCursor) Encode(f EventFilter) string {
	version, at, id, digest := eventCursorVersion, c.OccurredAt.UnixMicro(), c.ID, f.digest()
	token, err := json.Marshal(eventCursorToken{Version: &version, At: &at, ID: &id, Filter: &digest})
	if err != nil {
		panic(err)
	}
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
	if decoder.Decode(&token) != nil || decoder.More() ||
		token.Version == nil || *token.Version != eventCursorVersion ||
		token.At == nil || *token.At < eventCursorEarliest || *token.At > eventCursorLatest ||
		token.ID == nil || *token.ID == "" || !utf8.ValidString(*token.ID) || strings.ContainsRune(*token.ID, 0) ||
		token.Filter == nil {
		return EventCursor{}, invalid
	}
	if *token.Filter != f.digest() {
		return EventCursor{}, InvalidField("/cursor", FieldNotAllowed, "continues a list with other filters; start again from the first page")
	}
	return EventCursor{OccurredAt: time.UnixMicro(*token.At).UTC(), ID: *token.ID}, nil
}

func (f EventFilter) digest() string {
	canonical, err := json.Marshal(f)
	if err != nil {
		panic(err)
	}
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
		if scope != nil && (!ok || !scope.Allows(owner)) {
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
