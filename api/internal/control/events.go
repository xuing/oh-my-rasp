package control

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/netip"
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
// "unknown". Postgres renders the same table as SQL, so filters and counts
// agree with the severity a response shows.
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

// IngestedEvent is the event a store keeps for a reported one. It takes only
// the members a report may set: the server's own (deletion, purge, agent
// details) start empty. The severity is kept as reported and read once, into
// the severity every reader uses; the time is now when none was reported;
// attributes are copied through JSON, as Postgres keeps them, with the peer's
// address in one spelling. ID is the reported one, for the store to scope or
// replace.
func IngestedEvent(reported SecurityEvent, now time.Time) (SecurityEvent, error) {
	at := reported.OccurredAt
	if at.IsZero() {
		var err error
		if at, err = ReportedEventTime(&now); err != nil {
			return SecurityEvent{}, err
		}
	}
	attributes, err := canonicalEventAttributes(reported.Attributes)
	if err != nil {
		return SecurityEvent{}, err
	}
	respellRemoteAddr(attributes)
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
	// RemoteAddr is the peer the application's container named.
	RemoteAddr string
}

// EventRequestOf reads the request from the daemon's dotted attributes
// ("request.uri") or from a nested "request" object other producers send.
func EventRequestOf(attributes map[string]any) EventRequest {
	return EventRequest{
		Method:     requestAttribute(attributes, "method"),
		URI:        requestAttribute(attributes, "uri"),
		Query:      requestAttribute(attributes, "query"),
		RemoteAddr: requestAttribute(attributes, "remote_addr"),
	}
}

// remoteAddress is the one spelling of an IP address that events are stored
// and filtered by. Containers spell one address in several ways: Tomcat
// writes IPv6 in full, Jetty in brackets, and a dual-stack socket an IPv4
// peer as ::ffff:a.b.c.d. A zone names an interface of the reporting host.
func remoteAddress(reported string) (string, bool) {
	text := strings.TrimSpace(reported)
	if inner, ok := strings.CutPrefix(text, "["); ok {
		text = strings.TrimSuffix(inner, "]")
	}
	addr, err := netip.ParseAddr(text)
	if err != nil {
		return "", false
	}
	return addr.Unmap().WithZone("").String(), true
}

// respellRemoteAddr rewrites the peer address attributes report, where
// EventRequestOf reads it, as remoteAddress spells it. What is no address
// stays as reported.
func respellRemoteAddr(attributes map[string]any) {
	nested, _ := attributes["request"].(map[string]any)
	for key, members := range map[string]map[string]any{"request.remote_addr": attributes, "remote_addr": nested} {
		reported, _ := members[key].(string)
		if address, ok := remoteAddress(reported); ok {
			members[key] = address
		}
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
	// RemoteAddr is the address of the request's peer, in any spelling.
	RemoteAddr string
	// Search matches the message, the request URI or the peer's address,
	// ignoring case.
	Search string
	// From and To bound occurred_at to [From, To); unset is unbounded.
	From EventTime
	To   EventTime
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
// form (lists sorted without repeats), so equal filters select, compare and
// bind cursors alike. Its bounds are event times already (EventBoundOf).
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
	if f.RemoteAddr != "" {
		address, ok := remoteAddress(f.RemoteAddr)
		if !ok {
			fields = append(fields, FieldError{Path: "/remote_addr", Code: FieldInvalidFormat, Message: "must be an IPv4 or IPv6 address"})
		}
		f.RemoteAddr = address
	}
	if len(fields) > 0 {
		return EventFilter{}, ValidationError{Fields: fields}
	}
	f.Search = strings.TrimSpace(f.Search)
	return f, nil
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
	OccurredAt EventTime
	ID         string
}

// eventCursorToken is what an opaque cursor carries: its format version, the
// position (occurred_at in Unix microseconds, the precision of EventTime)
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
		token.At == nil || token.ID == nil || *token.ID == "" || !utf8.ValidString(*token.ID) || strings.ContainsRune(*token.ID, 0) ||
		token.Filter == nil {
		return EventCursor{}, invalid
	}
	if *token.Filter != f.digest() {
		return EventCursor{}, InvalidField("/cursor", FieldNotAllowed, "continues a list with other filters; start again from the first page")
	}
	at, ok := EventTimeFromUnixMicro(*token.At)
	if !ok {
		return EventCursor{}, invalid
	}
	return EventCursor{OccurredAt: at, ID: *token.ID}, nil
}

// digest identifies a normalized filter. Its bounds count in Unix
// microseconds, absent when unset; text and integers always marshal.
func (f EventFilter) digest() string {
	type canonicalFilter struct {
		EventFilter
		From, To *int64
	}
	micros := func(at EventTime) *int64 {
		if at.IsZero() {
			return nil
		}
		n := at.UnixMicro()
		return &n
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

// JudgeEventBatch decides whether a caller limited to scope may change the
// events eventIDs name: owners maps each event that exists to its
// application. Any event that is missing or outside scope refuses the whole
// batch: as forbidden for a caller who may not see every application, so that
// the answer does not tell which ids exist, and otherwise as ids that name no
// event. Events in a state the change does not apply to are the change's to
// skip.
func JudgeEventBatch(scope tenancy.Scope, eventIDs []string, owners map[string]string) error {
	var unresolved ValidationError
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
