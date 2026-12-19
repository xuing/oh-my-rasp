package httpapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/oapi-codegen/runtime"
	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/generated"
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
		document, err := parseDocument([]byte(tc.document), rules, nil, report)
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

// An error that is not a verdict on the request is the server's: a schema
// the engine cannot apply, here a pattern no regular expression compiles
// from, answers 500, not a member the caller got wrong, and the handler is
// not reached.
func TestAnEngineFaultIsNotAFieldError(t *testing.T) {
	broken := openapi3.NewObjectSchema().WithProperty("name", openapi3.NewStringSchema().WithPattern("("))
	contract := routeContract{method: http.MethodPost, pattern: "/broken", operation: "Broken", body: broken, bodyRequired: true}
	reached := false
	edge := NewServer(testMemoryStore(time.Now), discardLogger()).canonicalInputs(contract, smallForm, true)
	handler := edge(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }))
	request := httptest.NewRequest(http.MethodPost, "/broken", strings.NewReader(`{"name":"x"}`))
	request.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, request)
	assertErrorBody(t, rec, http.StatusInternalServerError, map[string]any{"error": "internal_error", "message": "The server could not complete the request."})
	if reached {
		t.Error("expected the handler not reached")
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

// A rule test's event attributes are any JSON values, which the binder
// binds to any, reading every number in them, at any depth, as a float64.
// One no float64 holds is refused out_of_range at its pointer, as the
// review's request was, never answered 500; one nearer zero than the least
// is 0, and an integer past 2^53 the nearest double. An agent event whose
// attribute no float64 holds is invalid_json, as the frozen agent contract
// answers a body it cannot decode.
func TestANumberBoundToAnyIsADouble(t *testing.T) {
	client, dispatched := newRecordingClient(t, NewServer(testMemoryStore(time.Now), discardLogger()))
	token := client.login(t)
	ruleTest := func(attributes string) string {
		return `{"rule":{"name":"r","hook":"sql","expression":"x"},"event":{"type":"attack","hook":"sql","attributes":` + attributes + `}}`
	}
	outOfRange := "must be between -1.7976931348623157e+308 and 1.7976931348623157e+308"
	for _, tc := range []struct{ attributes, path string }{
		{`{"amount":1e400}`, "/event/attributes/amount"},
		{`{"amount":-1e400}`, "/event/attributes/amount"},
		{`{"amount":{"by":[1,{"x":1e400}]}}`, "/event/attributes/amount/by/1/x"},
	} {
		rec := client.rawBody(t, http.MethodPost, "/api/v1/policies/test", token, nil, ruleTest(tc.attributes))
		want := map[string]any{"path": tc.path, "code": "out_of_range", "message": outOfRange}
		var answer struct {
			Fields []map[string]any `json:"fields"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &answer); rec.Code != http.StatusBadRequest || err != nil || len(answer.Fields) != 1 || !reflect.DeepEqual(answer.Fields[0], want) {
			t.Errorf("%s: expected 400 with only %v, got %d: %s", tc.attributes, want, rec.Code, rec.Body.String())
		}
		if requests := dispatched.take("TestPolicyRule"); len(requests) != 0 {
			t.Errorf("%s: expected the handler not reached, it received %d requests", tc.attributes, len(requests))
		}
	}
	for _, tc := range []struct {
		attributes string
		bound      any
	}{
		{`{"amount":1e-400}`, 0.0},
		{`{"amount":12345678901234567890}`, 12345678901234567890.0},
		{`{"amount":[1.5,{"by":-2}]}`, []any{1.5, map[string]any{"by": -2.0}}},
	} {
		client.rawBody(t, http.MethodPost, "/api/v1/policies/test", token, nil, ruleTest(tc.attributes))
		requests := dispatched.take("TestPolicyRule")
		if len(requests) != 1 {
			t.Errorf("%s: expected the handler reached once, it received %d requests", tc.attributes, len(requests))
			continue
		}
		if got := (*requests[0].(generated.TestPolicyRuleRequestObject).Body.Event.Attributes)["amount"]; !reflect.DeepEqual(got, tc.bound) {
			t.Errorf("%s: expected amount bound as %#v, got %#v", tc.attributes, tc.bound, got)
		}
	}

	agentID := client.registerAgent(t, defaultAppHeaders(), "env_default", "number-host")
	rec := client.rawBody(t, http.MethodPost, "/api/v1/events/batch", "", defaultAppHeaders(), `{"application_id":"app_default","environment_id":"env_default","agent_id":"`+agentID+`","events":[{"type":"attack","hook":"sql","severity":"high","message":"m","attributes":{"amount":1e400}}]}`)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `"invalid_json"`) {
		t.Fatalf("expected an agent attribute no float64 holds answered 400 invalid_json, got %d: %s", rec.Code, rec.Body.String())
	}
}

// A console body's integers reach the handler as the integers they are,
// however the client wrote them (1.0, 1e0, 10e-1), because the handler
// receives the value the edge validated; an integer no int64 holds and a
// number no double holds are refused at their pointers, and a number that
// is not an integer is the wrong type, all before any handler.
func TestIntegersBindAsTheIntegersTheyAre(t *testing.T) {
	server := NewServer(testMemoryStore(time.Now), discardLogger())
	client, dispatched := newRecordingClient(t, server)
	token := client.login(t)
	for _, written := range []string{"1", "1.0", "1e0", "10e-1", "0.001e3"} {
		rec := client.rawBody(t, http.MethodPost, "/api/v1/applications/app_default/secret/rotate", token, nil, `{"expected_secret_version":`+written+`}`)
		requests := dispatched.take("RotateApplicationSecret")
		if len(requests) != 1 || rec.Code != http.StatusNotImplemented {
			t.Fatalf("%s: expected the handler reached once, got %d requests and %d: %s", written, len(requests), rec.Code, rec.Body.String())
		}
		if got := requests[0].(generated.RotateApplicationSecretRequestObject).Body.ExpectedSecretVersion; got != 1 {
			t.Errorf("%s: expected the handler to receive 1, got %d", written, got)
		}
	}
	for _, tc := range []struct {
		target, body string
		field        map[string]any
	}{
		{"/api/v1/applications/app_default/secret/rotate", `{"expected_secret_version":9223372036854775808}`,
			map[string]any{"path": "/expected_secret_version", "code": "out_of_range", "message": "must be between -9223372036854775808 and 9223372036854775807"}},
		{"/api/v1/applications/app_default/secret/rotate", `{"expected_secret_version":1e999999999}`,
			map[string]any{"path": "/expected_secret_version", "code": "out_of_range", "message": "must be between -9223372036854775808 and 9223372036854775807"}},
		{"/api/v1/applications/app_default/secret/rotate", `{"expected_secret_version":1.5}`,
			map[string]any{"path": "/expected_secret_version", "code": "invalid_type", "message": "must be an integer"}},
		{"/api/v1/applications/app_default/secret/rotate", `{"expected_secret_version":1e-999999999}`,
			map[string]any{"path": "/expected_secret_version", "code": "invalid_type", "message": "must be an integer"}},
		// Exponents at the bounds of a machine integer, around digits that
		// would move them past it.
		{"/api/v1/applications/app_default/secret/rotate", `{"expected_secret_version":1e9223372036854775807}`,
			map[string]any{"path": "/expected_secret_version", "code": "out_of_range", "message": "must be between -9223372036854775808 and 9223372036854775807"}},
		{"/api/v1/applications/app_default/secret/rotate", `{"expected_secret_version":10e9223372036854775807}`,
			map[string]any{"path": "/expected_secret_version", "code": "out_of_range", "message": "must be between -9223372036854775808 and 9223372036854775807"}},
		{"/api/v1/applications/app_default/secret/rotate", `{"expected_secret_version":-1e9223372036854775807}`,
			map[string]any{"path": "/expected_secret_version", "code": "out_of_range", "message": "must be between -9223372036854775808 and 9223372036854775807"}},
		{"/api/v1/applications/app_default/secret/rotate", `{"expected_secret_version":0.1e-9223372036854775808}`,
			map[string]any{"path": "/expected_secret_version", "code": "invalid_type", "message": "must be an integer"}},
		{"/api/v1/applications/app_default/settings", `{"decision_model":{"block_threshold":1e400}}`,
			map[string]any{"path": "/decision_model/block_threshold", "code": "out_of_range", "message": "must be between -1.7976931348623157e+308 and 1.7976931348623157e+308"}},
	} {
		method := http.MethodPost
		if strings.HasSuffix(tc.target, "/settings") {
			method = http.MethodPatch
		}
		rec := client.rawBody(t, method, tc.target, token, nil, tc.body)
		var answer struct {
			Fields []map[string]any `json:"fields"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &answer)
		if rec.Code != http.StatusBadRequest || !slices.ContainsFunc(answer.Fields, func(field map[string]any) bool { return reflect.DeepEqual(field, tc.field) }) {
			t.Errorf("%s: expected 400 with %v, got %d: %s", tc.body, tc.field, rec.Code, rec.Body.String())
		}
	}
	if requests := dispatched.take("RotateApplicationSecret"); len(requests) != 0 {
		t.Errorf("expected no refused body to reach the handler, %d did", len(requests))
	}
	if !holdsNoBodies(server) {
		t.Error("expected every refused body's share of the admission pool given back")
	}
}

// exactInteger reads a number's digits and exponent without computing a
// power of ten, so no exponent costs more than its text.
func TestExactIntegerReadsTheTextAlone(t *testing.T) {
	for _, tc := range []struct {
		text, want string
		ok         bool
	}{
		{"0", "0", true}, {"-0.0e5", "0", true}, {"10", "10", true}, {"1.50e1", "15", true}, {"-1E+2", "-100", true},
		{"9223372036854775807", "9223372036854775807", true}, {"-9223372036854775808", "-9223372036854775808", true},
		{"9223372036854775808", "", false}, {"1e19", "", false}, {"1e99999999999999999999", "", false},
		{"0.5", "0.5", false}, {"1e-1", "1e-1", false}, {"1e-99999999999999999999", "1e-99999999999999999999", false},
		{"1e9223372036854775807", "", false}, {"10e9223372036854775807", "", false}, {"-1e9223372036854775807", "", false},
		{"0.1e-9223372036854775808", "0.1e-9223372036854775808", false}, {"1000e-9223372036854775808", "1000e-9223372036854775808", false},
		{"0e9223372036854775807", "0", true}, {"92233720368547758070e-1", "9223372036854775807", true},
	} {
		got, ok := exactInteger(tc.text)
		if string(got) != tc.want || ok != tc.ok {
			t.Errorf("%s: expected %q %v, got %q %v", tc.text, tc.want, tc.ok, got, ok)
		}
	}
}

// A console document has no bytes: should the binder ever fail to bind the
// value the edge validated, it fails with errBindingFallback, a server
// fault, and never decodes the body a second time without the edge.
func TestABoundConsoleDocumentIsNeverDecodedAgain(t *testing.T) {
	server := NewServer(testMemoryStore(time.Now), discardLogger())
	contract, err := contractFor(http.MethodPost, "/api/v1/applications/{appID}/secret/rotate")
	if err != nil {
		t.Fatal(err)
	}
	// A value the binder cannot bind, read as the edge reads a console body
	// but not validated, stands in for a contract and a bound type that
	// disagree.
	sent := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"expected_secret_version":"one"}`))
	sent.Header.Set("Content-Type", "application/json")
	request, err := canonicalBody(httptest.NewRecorder(), sent, contract, smallForm, true, newFieldReport())
	if err != nil {
		t.Fatal(err)
	}
	var body generated.SecretRotation
	if err := runtime.BindJSONBody(request, &body); !errors.Is(err, errBindingFallback) {
		t.Fatalf("expected errBindingFallback, got %v", err)
	}
	rec := httptest.NewRecorder()
	server.writeRequestError(rec, request, fmt.Errorf("can't decode JSON body: %w", errBindingFallback))
	assertErrorBody(t, rec, http.StatusInternalServerError, map[string]any{"error": "internal_error", "message": "The server could not complete the request."})
}
