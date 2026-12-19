package control_test

import (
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
		if got := control.EventSeverity(reported); got != want {
			t.Errorf("severity %q: expected %s, got %s", reported, want, got)
		}
	}
	for reported, want := range map[any]string{"block": "blocked", "log": "logged", "observe": "unknown", 1: "unknown"} {
		if got := control.EventAction(map[string]any{"action": reported}); got != want {
			t.Errorf("action %v: expected %s, got %s", reported, want, got)
		}
	}
	if got := control.EventAction(nil); got != "unknown" {
		t.Errorf("no action: expected unknown, got %s", got)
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
		control.FieldError{Path: "/type/1", Code: control.FieldInvalidFormat},
		control.FieldError{Path: "/hook", Code: control.FieldTooLong},
	)
	_, err = control.EventFilter{Actions: []string{"blocked", "logged", "unknown", "blocked"}}.Normalize()
	expectFields(t, err, control.FieldError{Path: "/action", Code: control.FieldTooLong})
	normalized, err := control.EventFilter{Types: []string{"hook", "attack", "hook"}, Search: "  union  ", From: time.Date(2026, 6, 1, 9, 0, 0, 0, time.FixedZone("JST", 9*3600))}.Normalize()
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(normalized.Types, []string{"attack", "hook"}) || normalized.Search != "union" || normalized.From.Location() != time.UTC {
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

func TestEventCursorIsBoundToItsFilter(t *testing.T) {
	filter, err := control.EventFilter{Types: []string{"hook", "attack"}}.Normalize()
	if err != nil {
		t.Fatal(err)
	}
	position := control.EventCursor{OccurredAt: time.Date(2026, 6, 1, 9, 0, 0, 123_456_000, time.UTC), ID: "evt_1"}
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
	for _, forged := range []string{"not-base64!", "e30", strings.Repeat("a", 600)} {
		_, err := control.DecodeEventCursor(forged, filter)
		var validation control.ValidationError
		if !errors.As(err, &validation) || len(validation.Fields) != 1 || validation.Fields[0].Path != "/cursor" {
			t.Fatalf("cursor %.20q: expected a /cursor error, got %v", forged, err)
		}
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
