package control_test

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
)

func TestEventSeverityAndActionReadAliasesAndUnknown(t *testing.T) {
	for reported, want := range map[string]string{
		"critical": "critical", "FATAL": "critical", " error ": "high", "Warning": "medium", "warn": "medium",
		"notice": "low", "debug": "info", "info": "info", "": "unknown", "weird": "unknown", "unknown": "unknown",
	} {
		if got := control.NormalizeEventSeverity(reported); got != want {
			t.Errorf("severity %q: expected %s, got %s", reported, want, got)
		}
	}
	for reported, want := range map[any]string{
		"block": "blocked", "monitor": "monitored", "log": "logged", "observe": "unknown", 1: "unknown",
		// One fold for every reader: ASCII case and padding, and the past tense.
		" BLOCK\t": "blocked", "\x01Logged\x1f": "logged", "\u00a0block": "unknown", "blocking": "unknown",
	} {
		if got := control.EventAction(map[string]any{"action": reported}); got != want {
			t.Errorf("action %v: expected %s, got %s", reported, want, got)
		}
	}
	if got := control.EventAction(nil); got != "unknown" {
		t.Errorf("no action: expected unknown, got %s", got)
	}
}

// Severity folds ASCII case only, as the migration of the stored severities
// does in a database of any locale: the dotted capital İ, which Go lowers to
// i, and the dotless ı, which a Turkish locale makes of I, leave a word
// unrecognized.
func TestEventSeverityFoldsCaseInASCIIOnly(t *testing.T) {
	for reported, want := range map[string]string{
		"HIGH": "high", "CRITICAL": "critical", "INFO": "info",
		"H\u0130GH": "unknown", "\u0130NFO": "unknown", "h\u0131gh": "unknown",
	} {
		if got := control.NormalizeEventSeverity(reported); got != want {
			t.Errorf("severity %q: expected %s, got %s", reported, want, got)
		}
	}
}

func expectFields(t *testing.T, err error, want ...control.FieldError) {
	t.Helper()
	var validation control.ValidationError
	if !errors.As(err, &validation) {
		t.Fatalf("expected a ValidationError, got %v", err)
	}
	got := make([]control.FieldError, len(validation.Fields))
	for i, field := range validation.Fields {
		got[i] = control.FieldError{Path: field.Path, Code: field.Code}
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("expected fields %v, got %v", want, validation.Fields)
	}
}

func TestEventFilterEnforcesTheContractLimits(t *testing.T) {
	_, err := control.EventFilter{Types: []string{"attack", "bogus"}, Severities: []string{"unknown"}, Hook: strings.Repeat("h", 201)}.Normalize()
	expectFields(t, err,
		control.FieldError{Path: "/type/1", Code: control.FieldInvalid},
		control.FieldError{Path: "/hook", Code: control.FieldTooLong},
	)
	_, err = control.EventFilter{Actions: []string{"blocked", "monitored", "logged", "unknown", "blocked"}}.Normalize()
	expectFields(t, err, control.FieldError{Path: "/action", Code: control.FieldTooLong})
	normalized, err := control.EventFilter{Types: []string{"hook", "attack", "hook"}, Search: "  union  "}.Normalize()
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(normalized.Types, []string{"attack", "hook"}) || normalized.Search != "union" {
		t.Fatalf("expected a canonical filter, got %+v", normalized)
	}
	for _, limit := range []int{0, 201} {
		_, err := control.EventPageSize(&limit)
		expectFields(t, err, control.FieldError{Path: "/limit", Code: control.FieldOutOfRange})
	}
	if size, err := control.EventPageSize(nil); err != nil || size != control.DefaultEventPageSize {
		t.Fatalf("expected the default page size, got %d (%v)", size, err)
	}
}

// Containers spell one address in several ways, and an analyst pastes it in
// another: what is stored and what filters it agree on one spelling.
func TestRemoteAddressHasOneSpelling(t *testing.T) {
	for spelling, want := range map[string]string{
		"203.0.113.7": "203.0.113.7", " 203.0.113.7 ": "203.0.113.7", "::ffff:203.0.113.7": "203.0.113.7",
		"2001:db8:0:0:0:0:0:1": "2001:db8::1", "[2001:DB8::1]": "2001:db8::1", "fe80::1%eth0": "fe80::1",
	} {
		filter, err := control.EventFilter{RemoteAddr: spelling}.Normalize()
		if err != nil || filter.RemoteAddr != want {
			t.Errorf("filter %q: expected %s, got %q (%v)", spelling, want, filter.RemoteAddr, err)
		}
		for _, attributes := range []map[string]any{
			{"request.remote_addr": spelling}, {"request": map[string]any{"remote_addr": spelling}},
		} {
			event, err := control.IngestedEvent(control.SecurityEvent{Attributes: attributes}, time.Now())
			if got := control.EventRequestOf(event.Attributes).RemoteAddr; err != nil || got != want {
				t.Errorf("event %v: expected %s, got %q (%v)", attributes, want, got, err)
			}
		}
	}
	// A container that reports no address is shown as it reported, and no address filter names it.
	event, err := control.IngestedEvent(control.SecurityEvent{Attributes: map[string]any{"request.remote_addr": "unknown"}}, time.Now())
	if got := control.EventRequestOf(event.Attributes).RemoteAddr; err != nil || got != "unknown" {
		t.Errorf("expected the text reported, got %q (%v)", got, err)
	}
	for _, text := range []string{"unknown", "203.0.113", "203.0.113.0/24", "203.0.113.7:443"} {
		_, err := control.EventFilter{RemoteAddr: text}.Normalize()
		expectFields(t, err, control.FieldError{Path: "/remote_addr", Code: control.FieldInvalidFormat})
	}
}

func TestEventCursorIsBoundToItsFilter(t *testing.T) {
	filter, err := control.EventFilter{Types: []string{"hook", "attack"}}.Normalize()
	if err != nil {
		t.Fatal(err)
	}
	position := control.EventCursor{OccurredAt: control.MustEventTime(time.Date(2026, 6, 1, 9, 0, 0, 123_456_000, time.UTC)), ID: "evt_1"}
	token := position.Encode(filter)
	same, _ := control.EventFilter{Types: []string{"attack", "hook"}}.Normalize()
	if decoded, err := control.DecodeEventCursor(token, same); err != nil || decoded != position {
		t.Fatalf("expected the position back with its microseconds, got %+v (%v)", decoded, err)
	}
	for _, other := range []control.EventFilter{{Types: []string{"attack"}}, {Types: []string{"attack", "hook"}, Deleted: true}} {
		normalized, _ := other.Normalize()
		_, err := control.DecodeEventCursor(token, normalized)
		expectFields(t, err, control.FieldError{Path: "/cursor", Code: control.FieldNotAllowed})
	}
}

// A cursor is not signed, so the server treats the one it gets as input like
// any other: a well-formed token with another position continues from that
// position in the same list, a token for other filters is refused whatever
// its position, and every member it reads is checked.
func TestEventCursorIsCheckedMemberByMember(t *testing.T) {
	filter, _ := control.EventFilter{Types: []string{"hook"}}.Normalize()
	digest := func(f control.EventFilter) string {
		var token struct {
			Filter string `json:"f"`
		}
		raw, err := base64.RawURLEncoding.DecodeString(control.EventCursor{OccurredAt: control.MustEventTime(time.UnixMicro(1_000_000)), ID: "x"}.Encode(f))
		if err != nil || json.Unmarshal(raw, &token) != nil {
			t.Fatal(err)
		}
		return token.Filter
	}
	token := func(body string) string { return base64.RawURLEncoding.EncodeToString([]byte(body)) }
	good := digest(filter)
	other, _ := control.EventFilter{Types: []string{"attack"}}.Normalize()

	moved := token(`{"v":1,"t":1780304400000000,"id":"evt_9","f":"` + good + `"}`)
	if decoded, err := control.DecodeEventCursor(moved, filter); err != nil || decoded.ID != "evt_9" || decoded.OccurredAt.UnixMicro() != 1780304400000000 {
		t.Fatalf("expected a modified position to continue from there, got %+v (%v)", decoded, err)
	}
	foreign := token(`{"v":1,"t":1780304400000000,"id":"evt_9","f":"` + digest(other) + `"}`)
	_, err := control.DecodeEventCursor(foreign, filter)
	expectFields(t, err, control.FieldError{Path: "/cursor", Code: control.FieldNotAllowed})
	tampered := token(`{"v":1,"t":1780304400000000,"id":"evt_9","f":"` + good[:len(good)-1] + `A"}`)
	_, err = control.DecodeEventCursor(tampered, filter)
	expectFields(t, err, control.FieldError{Path: "/cursor", Code: control.FieldNotAllowed})

	for name, body := range map[string]string{
		"no version":      `{"t":1780304400000000,"id":"evt_9","f":"` + good + `"}`,
		"unknown version": `{"v":2,"t":1780304400000000,"id":"evt_9","f":"` + good + `"}`,
		"no time":         `{"v":1,"id":"evt_9","f":"` + good + `"}`,
		"zero time":       `{"v":1,"t":-62135596800000000,"id":"evt_9","f":"` + good + `"}`,
		"before year 1":   `{"v":1,"t":-62135596800000001,"id":"evt_9","f":"` + good + `"}`,
		"time too late":   `{"v":1,"t":9223372036854775807,"id":"evt_9","f":"` + good + `"}`,
		"no id":           `{"v":1,"t":1780304400000000,"f":"` + good + `"}`,
		"empty id":        `{"v":1,"t":1780304400000000,"id":"","f":"` + good + `"}`,
		"id with NUL":     `{"v":1,"t":1780304400000000,"id":"a\u0000b","f":"` + good + `"}`,
		"no digest":       `{"v":1,"t":1780304400000000,"id":"evt_9"}`,
		"extra member":    `{"v":1,"t":1780304400000000,"id":"evt_9","f":"` + good + `","x":1}`,
		"trailing data":   `{"v":1,"t":1780304400000000,"id":"evt_9","f":"` + good + `"}{}`,
		"closing bracket": `{"v":1,"t":1780304400000000,"id":"evt_9","f":"` + good + `"}]`,
		"closing brace":   `{"v":1,"t":1780304400000000,"id":"evt_9","f":"` + good + `"}}`,
		"time past 9999":  `{"v":1,"t":253402300800000000,"id":"evt_9","f":"` + good + `"}`,
		"not an object":   `[1,2]`,
		"text time":       `{"v":1,"t":"1780304400000000","id":"evt_9","f":"` + good + `"}`,
	} {
		_, err := control.DecodeEventCursor(token(body), filter)
		if verr := (control.ValidationError{}); !errors.As(err, &verr) || len(verr.Fields) != 1 || verr.Fields[0].Code != control.FieldInvalidFormat {
			t.Fatalf("%s: expected invalid_format, got %v", name, err)
		}
	}
	for _, forged := range []string{"not-base64!", "e30", ""} {
		_, err := control.DecodeEventCursor(forged, filter)
		expectFields(t, err, control.FieldError{Path: "/cursor", Code: control.FieldInvalidFormat})
	}
	_, err = control.DecodeEventCursor(strings.Repeat("a", 600), filter)
	expectFields(t, err, control.FieldError{Path: "/cursor", Code: control.FieldTooLong})
}

// Event times have microsecond precision in every layer, so a bound with a
// finer remainder is rounded up to the next microsecond before it is matched,
// bound or hashed, and the same instant written in any zone is one filter.
func TestEventBoundsRoundUpToTheMicrosecond(t *testing.T) {
	at := time.Date(2026, 6, 1, 9, 0, 0, 123_456_000, time.UTC)
	bound := func(requested time.Time) control.EventTime {
		t.Helper()
		b, err := control.EventBoundOf(&requested, "/from", false)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	for _, tc := range []struct {
		name string
		from time.Time
		want time.Time
	}{
		{"on a microsecond", at, at},
		{"one nanosecond after", at.Add(1), at.Add(time.Microsecond)},
		{"999 nanoseconds after", at.Add(999), at.Add(time.Microsecond)},
		{"in another zone", at.Add(1).In(time.FixedZone("JST", 9*3600)), at.Add(time.Microsecond)},
	} {
		if got := bound(tc.from).Time(); !got.Equal(tc.want) || got.Location() != time.UTC {
			t.Fatalf("%s: expected %s, got %s", tc.name, tc.want, got)
		}
	}

	position := control.EventCursor{OccurredAt: control.MustEventTime(at), ID: "evt_1"}
	utc := control.EventFilter{From: bound(at.Add(500))}
	next := control.EventFilter{From: bound(at.Add(time.Microsecond))}
	if _, err := control.DecodeEventCursor(position.Encode(utc), next); err != nil {
		t.Fatalf("expected a bound just after and the next microsecond to be the same filter, got %v", err)
	}
	epoch := control.EventFilter{From: bound(time.Unix(0, 0))}
	if _, err := control.DecodeEventCursor(position.Encode(epoch), control.EventFilter{}); err == nil {
		t.Fatal("expected a bound at the epoch and no bound to be different filters")
	}
}

func TestValidateEventIDsEnforcesTheBatchLimits(t *testing.T) {
	expectFields(t, control.ValidateEventIDs(nil), control.FieldError{Path: "/ids", Code: control.FieldTooShort})
	expectFields(t, control.ValidateEventIDs(make([]string, 501)), control.FieldError{Path: "/ids", Code: control.FieldTooLong})
	expectFields(t, control.ValidateEventIDs([]string{"evt_a", "", "evt_a"}),
		control.FieldError{Path: "/ids/1", Code: control.FieldTooShort},
		control.FieldError{Path: "/ids/2", Code: control.FieldInvalid},
	)
	if err := control.ValidateEventIDs([]string{"evt_a", "evt_b"}); err != nil {
		t.Fatalf("expected a valid batch, got %v", err)
	}
}

// A cursor names exactly the positions stored events can have: any event
// time, from the first microsecond after the zero time to the last of the
// year 9999, and nothing outside them.
func TestEventCursorAcceptsEveryEventTime(t *testing.T) {
	filter, _ := control.EventFilter{}.Normalize()
	for _, reported := range []time.Time{
		time.Time{}.Add(time.Microsecond),
		time.Date(1, 1, 1, 12, 0, 0, 0, time.UTC),
		time.Unix(0, 0),
		time.Date(9999, 12, 31, 23, 59, 59, 999_999_999, time.UTC),
	} {
		at, err := control.ReportedEventTime(&reported)
		if err != nil {
			t.Fatalf("expected %s to be an event time: %v", reported.Format(time.RFC3339Nano), err)
		}
		cursor := control.EventCursor{OccurredAt: at, ID: "evt_1"}
		decoded, err := control.DecodeEventCursor(cursor.Encode(filter), filter)
		if err != nil || !decoded.OccurredAt.Equal(at) {
			t.Fatalf("expected the cursor of an event at %s back, got %+v (%v)", at, decoded, err)
		}
	}
	for _, reported := range []time.Time{
		time.Time{}.Add(time.Nanosecond),
		time.Date(0, 12, 31, 23, 0, 0, 0, time.UTC),
		time.Date(9999, 12, 31, 23, 0, 0, 0, time.FixedZone("", -5*3600)),
	} {
		_, err := control.ReportedEventTime(&reported)
		expectFields(t, err, control.FieldError{Path: "/occurred_at", Code: control.FieldOutOfRange})
	}
	if at, err := control.ReportedEventTime(nil); err != nil || !at.IsZero() {
		t.Fatalf("expected an unreported time unset, got %s (%v)", at, err)
	}
}

// A bound outside the range of event times, the zero time included, selects what an open end selects
// when it is on the open side, and is refused where no event could be in the
// window.
func TestEventBoundsOutsideTheEventTimesClampOrRefuse(t *testing.T) {
	for _, tc := range []struct {
		name  string
		at    time.Time
		upper bool
		open  bool
	}{
		{"an end after the year 9999", time.Date(9999, 12, 31, 23, 59, 59, 999_999_999, time.UTC), true, true},
		{"a start before the first event time", time.Date(-1, 12, 31, 0, 0, 0, 0, time.UTC), false, true},
		{"a start after the year 9999", time.Date(10000, 1, 1, 0, 0, 0, 1_000, time.UTC), false, false},
		{"an end before the first event time", time.Date(-1, 12, 31, 0, 0, 0, 0, time.UTC), true, false},
		{"a start at the zero time", time.Time{}, false, true},
		{"an end at the zero time", time.Time{}, true, false},
	} {
		bound, err := control.EventBoundOf(&tc.at, "/b", tc.upper)
		if tc.open && (err != nil || !bound.IsZero()) {
			t.Fatalf("%s: expected an open end, got %s (%v)", tc.name, bound, err)
		}
		if !tc.open {
			expectFields(t, err, control.FieldError{Path: "/b", Code: control.FieldOutOfRange})
		}
	}
}
