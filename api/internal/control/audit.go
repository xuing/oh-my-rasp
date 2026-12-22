package control

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"iter"
	"strings"
	"time"
	"unicode/utf8"
)

// ActorKind says what kind of party did something.
type ActorKind string

const (
	ActorUser   ActorKind = "user"
	ActorSystem ActorKind = "system"
)

// RecordedActor is who did something, as recorded when they did it: the
// user's id and the name and email the account had then. The record links to
// nothing, so renaming or deleting the user changes none of it. Agents and the
// system have no name or email; the system has no id either.
type RecordedActor struct {
	Kind  ActorKind
	ID    string
	Email string
	Name  string
}

// UserActor records the user with the id as they are now: the account's email
// and name, or only the id for an account that is gone.
func UserActor(id string, email string, name string) RecordedActor {
	return RecordedActor{Kind: ActorUser, ID: id, Email: email, Name: name}
}

// AuditLog is one recorded action.
type AuditLog struct {
	ID    string
	Actor RecordedActor
	// Action is an AuditAction, or a name an earlier version recorded.
	Action    string
	Resource  string
	Details   map[string]any
	CreatedAt time.Time
}

// ResourceName is the name of what the action was done to, as the details
// recorded it: a user's email, the name of anything else. It is empty when
// they hold none.
func (l AuditLog) ResourceName() string {
	member := "name"
	if strings.HasPrefix(l.Action, "user.") {
		member = "email"
	}
	name, _ := l.Details[member].(string)
	return name
}

const (
	DefaultAuditPageSize = 50
	MaxAuditPageSize     = 200
	// AuditExportCap is the most entries one export holds.
	AuditExportCap = 10000

	maxAuditActorLength    = 200
	maxAuditActionLength   = 100
	maxAuditResourceLength = 200
	maxAuditCursorLength   = 512
)

// AuditFilter selects audit entries. Empty text and nil bounds select
// everything; a bound that is present is a bound whatever time it names.
type AuditFilter struct {
	// ActorID is the id the entries were recorded for, exactly.
	ActorID string
	// Action is the action name, exactly: an AuditAction, or a name an earlier
	// version recorded.
	Action string
	// Resource is a resource id or the start of ids and names.
	Resource string
	// From is inclusive and To exclusive.
	From *time.Time
	To   *time.Time
}

var (
	// auditBoundEarliest and auditBoundLatest bound a list's time bounds, once
	// in UTC and ceiled: wide enough for any RFC 3339 time in any offset, and
	// within the range PostgreSQL keeps.
	auditBoundEarliest = time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC)
	auditBoundLatest   = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)
)

// Normalize enforces the contract's limits on f and returns it in canonical
// form (bounds in UTC ceiled to the microsecond audit entries keep), so equal
// filters select, compare and bind cursors alike. Both bounds are ceiled: over
// microsecond timestamps, [from, to) holds the same entries whether a bound is
// written with its sub-microsecond remainder or rounded up past it. The window
// is checked as supplied, before any rounding, so a window reversed by less
// than a microsecond is still reversed.
func (f AuditFilter) Normalize() (AuditFilter, error) {
	var fields []FieldError
	for _, text := range []struct {
		path, value string
		max         int
	}{
		{"/actor_id", f.ActorID, maxAuditActorLength},
		{"/action", f.Action, maxAuditActionLength},
		{"/resource", f.Resource, maxAuditResourceLength},
	} {
		if utf8.RuneCountInString(text.value) > text.max {
			fields = append(fields, FieldError{Path: text.path, Code: FieldTooLong, Message: fmt.Sprintf("must be at most %d characters", text.max)})
		}
	}
	supplied := f
	f.From, f.To = ceilBound(f.From), ceilBound(f.To)
	for _, bound := range []struct {
		path string
		at   *time.Time
	}{{"/from", f.From}, {"/to", f.To}} {
		if bound.at != nil && (bound.at.Before(auditBoundEarliest) || bound.at.After(auditBoundLatest)) {
			fields = append(fields, FieldError{Path: bound.path, Code: FieldOutOfRange, Message: "must be from the year 0 to the start of the year 10000"})
		}
	}
	if len(fields) == 0 && supplied.From != nil && supplied.To != nil && supplied.To.Before(*supplied.From) {
		fields = append(fields, FieldError{Path: "/to", Code: FieldOutOfRange, Message: "must not be before from"})
	}
	if len(fields) > 0 {
		return AuditFilter{}, ValidationError{Fields: fields}
	}
	return f, nil
}

// ceilBound is an optional bound in UTC at the next whole microsecond, the
// precision audit times keep: an absent bound stays absent. It returns a new
// value and leaves the caller's alone.
func ceilBound(bound *time.Time) *time.Time {
	if bound == nil {
		return nil
	}
	at := bound.UTC()
	if floor := at.Truncate(time.Microsecond); !floor.Equal(at) {
		at = floor.Add(time.Microsecond)
	}
	return &at
}

// AuditPageSize is the page size a list request asks for, defaulted.
func AuditPageSize(limit *int) (int, error) {
	if limit == nil {
		return DefaultAuditPageSize, nil
	}
	if *limit < 1 || *limit > MaxAuditPageSize {
		return 0, InvalidField("/limit", FieldOutOfRange, fmt.Sprintf("must be from 1 to %d", MaxAuditPageSize))
	}
	return *limit, nil
}

// AuditCursor is a position in a list of entries: the last entry of a page.
type AuditCursor struct {
	CreatedAt time.Time
	ID        string
}

// CursorOf is the position of entry in a list.
func CursorOf(entry AuditLog) AuditCursor {
	return AuditCursor{CreatedAt: entry.CreatedAt, ID: entry.ID}
}

// auditCursorToken is what an opaque cursor carries: its format version, the
// position (created_at in Unix microseconds, the precision PostgreSQL keeps)
// and a digest of the filter it continues. Pointers tell a missing member
// from a zero one.
type auditCursorToken struct {
	Version *int    `json:"v"`
	At      *int64  `json:"t"`
	ID      *string `json:"id"`
	Filter  *string `json:"f"`
}

const auditCursorVersion = 1

// Encode renders the cursor for a list selected by f, which must be
// normalized.
func (c AuditCursor) Encode(f AuditFilter) string {
	version, at, id, digest := auditCursorVersion, c.CreatedAt.UnixMicro(), c.ID, f.digest()
	// Integers and strings always marshal.
	token, _ := json.Marshal(auditCursorToken{Version: &version, At: &at, ID: &id, Filter: &digest})
	return base64.RawURLEncoding.EncodeToString(token)
}

// DecodeAuditCursor reads a cursor for a list selected by f, which must be
// normalized, and checks every member it decodes. A cursor is not signed: it
// is only where the list continues, and the filters bound what the
// continuation shows, so forging one grants nothing the filters do not
// already allow. A cursor made for other filters is refused: it names a
// position in another list.
func DecodeAuditCursor(cursor string, f AuditFilter) (AuditCursor, error) {
	if len(cursor) > maxAuditCursorLength {
		return AuditCursor{}, InvalidField("/cursor", FieldTooLong, fmt.Sprintf("must be at most %d characters", maxAuditCursorLength))
	}
	invalid := InvalidField("/cursor", FieldInvalidFormat, "is not a valid cursor")
	raw, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil {
		return AuditCursor{}, invalid
	}
	var token auditCursorToken
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&token) != nil || decoder.Decode(&struct{}{}) != io.EOF ||
		token.Version == nil || *token.Version != auditCursorVersion ||
		token.At == nil || *token.At < auditBoundEarliest.UnixMicro() || *token.At > auditBoundLatest.UnixMicro() ||
		token.ID == nil || *token.ID == "" || !StorableText(*token.ID) ||
		token.Filter == nil {
		return AuditCursor{}, invalid
	}
	if *token.Filter != f.digest() {
		return AuditCursor{}, InvalidField("/cursor", FieldNotAllowed, "continues a list with other filters; start again from the first page")
	}
	return AuditCursor{CreatedAt: time.UnixMicro(*token.At).UTC(), ID: *token.ID}, nil
}

// digest identifies a normalized filter. Its bounds count in Unix
// microseconds, which cover every bound Normalize accepts, and an absent
// bound is null, so the Unix epoch is not mistaken for no bound; text and
// integers always marshal.
func (f AuditFilter) digest() string {
	micros := func(at *time.Time) *int64 {
		if at == nil {
			return nil
		}
		count := at.UnixMicro()
		return &count
	}
	canonical, _ := json.Marshal(struct {
		ActorID, Action, Resource string
		From, To                  *int64
	}{f.ActorID, f.Action, f.Resource, micros(f.From), micros(f.To)})
	sum := sha256.Sum256(canonical)
	return base64.RawURLEncoding.EncodeToString(sum[:12])
}

// AuditPage is one page of a list.
type AuditPage struct {
	Items []AuditLog
	// Next is the position after the last item; nil on the last page.
	Next *AuditCursor
}

// AuditExport is the entries an export holds, read from one snapshot of the
// log so that what Truncated says is true of what Entries yields. Close
// releases it.
type AuditExport interface {
	// Truncated reports that more entries match than the export holds; it
	// holds the newest ones.
	Truncated() bool
	// Entries yields the entries newest first. An error ends the sequence.
	Entries() iter.Seq2[AuditLog, error]
	Close() error
}
