package control

import (
	"database/sql/driver"
	"encoding/json"
	"fmt"
	"time"
)

// EventTime is when an event occurred, as every layer keeps it: an instant in
// UTC on the microsecond grid, from the first microsecond after the zero time
// to the last one before the year 10000 (the years RFC 3339 writes). Postgres
// holds it exactly, cursors as Unix microseconds, and every conversion is a
// method here, so no layer rounds or bounds it differently.
// The zero value is unset: no event time, or an open end of a window.
type EventTime struct{ at time.Time }

var (
	eventTimeEarliest = time.Time{}.Add(time.Microsecond)
	eventTimeLatest   = time.Date(9999, 12, 31, 23, 59, 59, 999_999_000, time.UTC)
	errEventTimeRange = fmt.Errorf("must be after %s and before the year 10000", time.Time{}.Format(time.RFC3339))
)

// eventTimeIn is at as an EventTime when it is on the grid and in range.
func eventTimeIn(at time.Time) (EventTime, bool) {
	at = at.UTC()
	if !at.Equal(at.Truncate(time.Microsecond)) || at.Before(eventTimeEarliest) || at.After(eventTimeLatest) {
		return EventTime{}, false
	}
	return EventTime{at}, true
}

// ReportedEventTime is the event time a report states, truncated to the
// microsecond; unset when it states none, which a store reads as now.
func ReportedEventTime(reported *time.Time) (EventTime, error) {
	if reported == nil {
		return EventTime{}, nil
	}
	at, ok := eventTimeIn(reported.UTC().Truncate(time.Microsecond))
	if !ok {
		return EventTime{}, InvalidField("/occurred_at", FieldOutOfRange, errEventTimeRange.Error())
	}
	return at, nil
}

// EventTimeFromUnixMicro is the event time a count of Unix microseconds names,
// as a cursor carries it.
func EventTimeFromUnixMicro(micros int64) (EventTime, bool) {
	if micros < eventTimeEarliest.UnixMicro() || micros > eventTimeLatest.UnixMicro() {
		return EventTime{}, false
	}
	return EventTime{time.UnixMicro(micros).UTC()}, true
}

// EventBoundOf is a requested end of a window [from, to) over event times,
// ceiled to the microsecond: over microsecond times the window holds the
// same events either way. A bound outside the range of event times is
// clamped where that selects the same events (an open end), and refused
// where the window could hold no event at all. A bound not requested is an
// open end; the zero time is a time like any other. path names the bound.
func EventBoundOf(requested *time.Time, path string, upper bool) (EventTime, error) {
	if requested == nil {
		return EventTime{}, nil
	}
	at := requested.UTC()
	if floor := at.Truncate(time.Microsecond); !floor.Equal(at) {
		at = floor.Add(time.Microsecond)
	}
	switch {
	case at.Before(eventTimeEarliest) && !upper, at.After(eventTimeLatest) && upper:
		return EventTime{}, nil
	case at.Before(eventTimeEarliest), at.After(eventTimeLatest):
		return EventTime{}, InvalidField(path, FieldOutOfRange, errEventTimeRange.Error())
	}
	return EventTime{at}, nil
}

// MustEventTime is at as an event time, for times a program states itself
// (tests, fixtures). It panics on a time off the grid or out of range.
func MustEventTime(at time.Time) EventTime {
	t, ok := eventTimeIn(at)
	if !ok {
		panic(fmt.Sprintf("control: %s is not an event time", at.Format(time.RFC3339Nano)))
	}
	return t
}

func (t EventTime) IsZero() bool                { return t.at.IsZero() }
func (t EventTime) Time() time.Time             { return t.at }
func (t EventTime) UnixMicro() int64            { return t.at.UnixMicro() }
func (t EventTime) Before(other EventTime) bool { return t.at.Before(other.at) }
func (t EventTime) Equal(other EventTime) bool  { return t.at.Equal(other.at) }
func (t EventTime) Compare(other EventTime) int { return t.at.Compare(other.at) }
func (t EventTime) Add(d time.Duration) EventTime {
	return MustEventTime(t.at.Add(d).Truncate(time.Microsecond))
}
func (t EventTime) String() string { return t.at.Format(time.RFC3339Nano) }

// Value binds the event time to Postgres, which keeps microseconds exactly.
func (t EventTime) Value() (driver.Value, error) {
	if t.IsZero() {
		return nil, nil
	}
	return t.at, nil
}

// Scan reads an event time Postgres holds.
func (t *EventTime) Scan(src any) error {
	at, ok := src.(time.Time)
	if !ok {
		return fmt.Errorf("control: cannot scan %T into an event time", src)
	}
	if *t, ok = eventTimeIn(at); !ok {
		return fmt.Errorf("control: stored time %s is not an event time", at.Format(time.RFC3339Nano))
	}
	return nil
}

func (t EventTime) MarshalJSON() ([]byte, error) { return json.Marshal(t.at) }

func (t *EventTime) UnmarshalJSON(data []byte) error {
	var at time.Time
	if err := json.Unmarshal(data, &at); err != nil {
		return err
	}
	parsed, ok := eventTimeIn(at)
	if !ok && !at.IsZero() {
		return fmt.Errorf("control: %s is not an event time", at.Format(time.RFC3339Nano))
	}
	*t = parsed
	return nil
}
