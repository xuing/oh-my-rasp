package httpapi

import (
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/ohmyrasp/control-plane/internal/control"
)

// Each keyword the schema engine checks answers with its field code, at the
// member's pointer, in words that name the bound, keywords the contract does
// not use yet included, so a schema that starts to use one is answered the
// same way.
func TestEveryKeywordAnswersWithItsFieldCode(t *testing.T) {
	var schema openapi3.Schema
	if err := json.Unmarshal([]byte(`{
		"type": "object",
		"additionalProperties": false,
		"required": ["name"],
		"maxProperties": 3,
		"properties": {
			"name": {"type": "string", "minLength": 2, "maxLength": 4, "pattern": "^[a-z]+$"},
			"count": {"type": "integer", "minimum": 1, "maximum": 9, "multipleOf": 2},
			"ratio": {"type": "number", "exclusiveMinimum": 0, "exclusiveMaximum": 1},
			"big": {"type": "integer", "format": "int64"},
			"kind": {"type": "string", "enum": ["a", "b"]},
			"level": {"type": "integer", "enum": [1, 2]},
			"weight": {"type": "number", "enum": [0.5, 1.5]},
			"tags": {"type": "array", "minItems": 1, "maxItems": 2, "uniqueItems": true, "items": {"type": "string"}},
			"when": {"type": "string", "format": "date-time"},
			"mail": {"type": "string", "format": "email"},
			"url": {"type": "string", "format": "uri"},
			"nested": {"type": "object", "minProperties": 1, "properties": {"flag": {"type": "boolean"}}},
			"both": {"allOf": [{"type": "object", "required": ["a"]}, {"type": "object", "required": ["b"]}]}
		}
	}`), &schema); err != nil {
		t.Fatal(err)
	}
	field := func(path, code, message string) control.FieldError {
		return control.FieldError{Path: path, Code: code, Message: message}
	}
	const urlMessage = "must be an http or https URL with a host and no user name or password"
	for _, tc := range []struct {
		document string
		want     []control.FieldError
	}{
		{`{}`, []control.FieldError{field("/name", control.FieldRequired, "is required")}},
		{`{"name":"ab","both":{}}`, []control.FieldError{field("/both/a", control.FieldRequired, "is required"), field("/both/b", control.FieldRequired, "is required")}},
		{`{"name":5}`, []control.FieldError{field("/name", control.FieldInvalidType, "must be a string")}},
		{`{"name":"ab","nested":{"flag":"yes"}}`, []control.FieldError{field("/nested/flag", control.FieldInvalidType, "must be true or false")}},
		{`{"name":null}`, []control.FieldError{field("/name", control.FieldInvalidType, "must not be null")}},
		{`{"name":"ab","kind":null}`, []control.FieldError{field("/kind", control.FieldInvalidType, "must not be null")}},
		{`{"name":"abcde"}`, []control.FieldError{field("/name", control.FieldTooLong, "must be at most 4 characters")}},
		{`{"name":"a"}`, []control.FieldError{field("/name", control.FieldTooShort, "must be at least 2 characters")}},
		{`{"name":"ab","tags":["a","b","c"]}`, []control.FieldError{field("/tags", control.FieldTooLong, "must have at most 2 items")}},
		{`{"name":"ab","tags":[]}`, []control.FieldError{field("/tags", control.FieldTooShort, "must have at least 1 item")}},
		{`{"name":"ab","count":2,"kind":"a","when":"2026-05-01T00:00:00Z"}`, []control.FieldError{field("", control.FieldTooLong, "must have at most 3 members")}},
		{`{"name":"ab","nested":{}}`, []control.FieldError{field("/nested", control.FieldTooShort, "must have at least 1 member")}},
		{`{"name":"ab","count":0}`, []control.FieldError{field("/count", control.FieldOutOfRange, "must be at least 1")}},
		{`{"name":"ab","count":10}`, []control.FieldError{field("/count", control.FieldOutOfRange, "must be at most 9")}},
		{`{"name":"ab","ratio":0}`, []control.FieldError{field("/ratio", control.FieldOutOfRange, "must be greater than 0")}},
		{`{"name":"ab","ratio":1}`, []control.FieldError{field("/ratio", control.FieldOutOfRange, "must be less than 1")}},
		{`{"name":"ab","big":10000000000000000000}`, []control.FieldError{field("/big", control.FieldOutOfRange, "is out of range")}},
		{`{"name":"AB"}`, []control.FieldError{field("/name", control.FieldInvalidFormat, "is not in the expected format")}},
		{`{"name":"ab","when":"yesterday"}`, []control.FieldError{field("/when", control.FieldInvalidFormat, "must be an RFC 3339 date-time")}},
		{`{"name":"ab","mail":"a@b.test\n"}`, []control.FieldError{field("/mail", control.FieldInvalidFormat, "must be an email address")}},
		{`{"name":"ab","url":"/relative"}`, []control.FieldError{field("/url", control.FieldInvalidFormat, urlMessage)}},
		{`{"name":"ab","url":"https://"}`, []control.FieldError{field("/url", control.FieldInvalidFormat, urlMessage)}},
		{`{"name":"ab","url":"https://:443/hook"}`, []control.FieldError{field("/url", control.FieldInvalidFormat, urlMessage)}},
		{`{"name":"ab","url":"https://user:password@example.test/hook"}`, []control.FieldError{field("/url", control.FieldInvalidFormat, urlMessage)}},
		{`{"name":"ab","url":"https://@example.test/hook"}`, []control.FieldError{field("/url", control.FieldInvalidFormat, urlMessage)}},
		{`{"name":"ab","url":"ftp://example.test/hook"}`, []control.FieldError{field("/url", control.FieldInvalidFormat, urlMessage)}},
		{`{"name":"ab","kind":"c"}`, []control.FieldError{field("/kind", control.FieldInvalid, `must be one of "a", "b"`)}},
		{`{"name":"ab","kind":5}`, []control.FieldError{field("/kind", control.FieldInvalidType, "must be a string")}},
		{`{"name":"ab","kind":["a"]}`, []control.FieldError{field("/kind", control.FieldInvalidType, "must be a string")}},
		{`{"name":"ab","level":2.5}`, []control.FieldError{field("/level", control.FieldInvalidType, "must be an integer")}},
		{`{"name":"ab","level":3}`, []control.FieldError{field("/level", control.FieldInvalid, "must be one of 1, 2")}},
		{`{"name":"ab","weight":1}`, []control.FieldError{field("/weight", control.FieldInvalid, "must be one of 0.5, 1.5")}},
		{`{"name":"ab","tags":["a","a"]}`, []control.FieldError{field("/tags", control.FieldInvalid, "must not repeat an item")}},
		{`{"name":"ab","count":3}`, []control.FieldError{field("/count", control.FieldInvalid, "must be a multiple of 2")}},
		{`{"name":"ab","a/b~c":1,"extra":2}`, []control.FieldError{field("/a~1b~0c", control.FieldNotAllowed, "is not allowed"), field("/extra", control.FieldNotAllowed, "is not allowed")}},
		{`{"name":5,"kind":"c","count":0}`, []control.FieldError{
			field("/count", control.FieldOutOfRange, "must be at least 1"), field("/kind", control.FieldInvalid, `must be one of "a", "b"`), field("/name", control.FieldInvalidType, "must be a string"),
		}},
	} {
		report := newFieldReport()
		document, err := parseDocument([]byte(tc.document), rules, report)
		if err != nil {
			t.Fatal(err)
		}
		if err := describeSchemaViolations(schema.VisitJSON(document, append([]openapi3.SchemaValidationOption{openapi3.VisitAsRequest(), openapi3.MultiErrors()}, contractFormats...)...), "", report); err != nil {
			t.Fatalf("%s: %v", tc.document, err)
		}
		var fields []control.FieldError
		if err := report.err(); err != nil {
			fields = err.(control.ValidationError).Fields
		}
		if !reflect.DeepEqual(fields, tc.want) {
			t.Errorf("%s: expected %v, got %v", tc.document, tc.want, fields)
		}
	}
}

// An error that is not a verdict on the request is the server's, returned
// as it is rather than reported as a member the caller got wrong.
func TestAnEngineFaultIsNotAFieldError(t *testing.T) {
	fault := errors.New("the engine could not apply the schema")
	report := newFieldReport()
	if err := describeSchemaViolations(fault, "", report); err != fault || report.err() != nil {
		t.Fatalf("expected the fault returned and no field, got %v and %v", err, report.err())
	}
}

// The uri format is checked as an http(s) URL (control.ValidateHTTPURL), so
// every schema the contract formats as uri must be one: its pattern says so.
func TestEveryURIIsAnHTTPURL(t *testing.T) {
	seen := map[*openapi3.Schema]bool{}
	uris := 0
	var visit func(where string, schema *openapi3.Schema)
	visit = func(where string, schema *openapi3.Schema) {
		if schema == nil || seen[schema] {
			return
		}
		seen[schema] = true
		if schema.Format == "uri" {
			uris++
			if schema.Pattern != "^https?://" {
				t.Errorf("%s is a uri without the pattern ^https?://", where)
			}
		}
		for _, child := range slices.Concat(schema.AllOf, schema.AnyOf, schema.OneOf, []*openapi3.SchemaRef{schema.Not, schema.Items, schema.AdditionalProperties.Schema}) {
			if child != nil {
				visit(where, child.Value)
			}
		}
		for name, property := range schema.Properties {
			visit(where+"."+name, property.Value)
		}
	}
	for name, schema := range spec.Components.Schemas {
		visit(name, schema.Value)
	}
	for path, item := range spec.Paths.Map() {
		for method, operation := range item.Operations() {
			for _, parameter := range slices.Concat(item.Parameters, operation.Parameters) {
				visit(method+" "+path+" "+parameter.Value.Name, parameter.Value.Schema.Value)
			}
			if operation.RequestBody != nil {
				for _, media := range operation.RequestBody.Value.Content {
					visit(method+" "+path+" body", media.Schema.Value)
				}
			}
		}
	}
	if uris == 0 {
		t.Fatal("expected the contract to format some URL as uri")
	}
}
