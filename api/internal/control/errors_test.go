package control

import (
	"errors"
	"fmt"
	"testing"
)

func TestTypedErrorsMatchTheirSentinels(t *testing.T) {
	validation := fmt.Errorf("register: %w", InvalidField("/environment_id", FieldRequired, "is required"))
	if !errors.Is(validation, ErrInvalid) {
		t.Fatal("a ValidationError must be ErrInvalid")
	}
	var fields ValidationError
	if !errors.As(validation, &fields) || fields.Fields[0].Path != "/environment_id" {
		t.Fatalf("expected the field error to be recoverable, got %#v", fields)
	}
	conflict := fmt.Errorf("create: %w", ConflictError{Resource: "application", Field: "/name", Message: "taken"})
	if !errors.Is(conflict, ErrConflict) || errors.Is(conflict, ErrInvalid) {
		t.Fatal("a ConflictError must be ErrConflict and nothing else")
	}
}

func TestFieldNameRendersPointersForPeople(t *testing.T) {
	for pointer, want := range map[string]string{
		"":              "Request body",
		"/name":         "name",
		"/rules/0/hook": "rules.0.hook",
		"/labels/a~1b":  "labels.a/b",
		"/labels/a~0b":  "labels.a~b",
	} {
		if got := FieldName(pointer); got != want {
			t.Errorf("FieldName(%q) = %q, want %q", pointer, got, want)
		}
	}
}
