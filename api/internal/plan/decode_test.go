package plan

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/getkin/kin-openapi/openapi3"
	openapi_types "github.com/oapi-codegen/runtime/types"
	"github.com/ohmyrasp/control-plane/internal/control"
)

// roomy are limits no test body reaches unless it means to.
var roomy = Limits{Bytes: 1 << 20, Values: 1 << 16, Depth: 16}

// bodyOf is the plan of a body of the schema written as JSON, read into T.
func bodyOf[T any](t testing.TB, schema string, strict bool, limits Limits) *Body {
	t.Helper()
	var parsed openapi3.Schema
	if err := json.Unmarshal([]byte(schema), &parsed); err != nil {
		t.Fatal(err)
	}
	typ := reflect.TypeFor[T]()
	root, err := compile(&parsed, typ, strict, "test")
	if err != nil {
		t.Fatal(err)
	}
	return &Body{Limits: limits, root: root, typ: typ}
}

// read decodes document by body and returns the value read, the members it
// refused and the error that ended the reading.
func read(body *Body, document string) (any, []control.FieldError, error) {
	report := &Report{}
	value, err := body.Decode(strings.NewReader(document), int64(len(document)), report)
	var invalid control.ValidationError
	if errors.As(report.Err(), &invalid) {
		return value, invalid.Fields, err
	}
	return value, nil, err
}

func field(path, code, message string) control.FieldError {
	return control.FieldError{Path: path, Code: code, Message: message}
}

type keywordDocument struct {
	Name   string               `json:"name"`
	Count  *int                 `json:"count,omitempty"`
	Ratio  *float64             `json:"ratio,omitempty"`
	Share  *float32             `json:"share,omitempty"`
	Big    *int64               `json:"big,omitempty"`
	Kind   *string              `json:"kind,omitempty"`
	Tags   *[]string            `json:"tags,omitempty"`
	When   *time.Time           `json:"when,omitempty"`
	Mail   *openapi_types.Email `json:"mail,omitempty"`
	URL    *string              `json:"url,omitempty"`
	Nested *struct {
		Flag *bool `json:"flag,omitempty"`
	} `json:"nested,omitempty"`
	Both *struct {
		A *string `json:"a,omitempty"`
		B *string `json:"b,omitempty"`
	} `json:"both,omitempty"`
	Free *map[string]any `json:"free,omitempty"`
}

const keywordSchema = `{
	"type": "object",
	"additionalProperties": false,
	"required": ["name"],
	"properties": {
		"name": {"type": "string", "minLength": 2, "maxLength": 4, "pattern": "^[a-zé]+$"},
		"count": {"type": "integer", "minimum": 1, "maximum": 9},
		"ratio": {"type": "number", "format": "double", "exclusiveMinimum": 0, "exclusiveMaximum": 1},
		"share": {"type": "number"},
		"big": {"type": "integer", "format": "int64"},
		"kind": {"type": "string", "enum": ["a", "b"]},
		"tags": {"type": "array", "minItems": 1, "maxItems": 2, "uniqueItems": true, "items": {"type": "string", "maxLength": 3}},
		"when": {"type": "string", "format": "date-time"},
		"mail": {"type": "string", "format": "email", "maxLength": 254},
		"url": {"type": "string", "format": "uri", "maxLength": 2048},
		"nested": {"type": "object", "minProperties": 1, "properties": {"flag": {"type": "boolean"}}},
		"both": {"allOf": [{"type": "object", "required": ["a"], "properties": {"a": {"type": "string"}}}, {"type": "object", "required": ["b"], "properties": {"b": {"type": "string"}}}]},
		"free": {"type": "object", "additionalProperties": true, "minProperties": 1, "maxProperties": 2}
	}
}`

// Each keyword a request schema may use answers with its field code, at the
// member's pointer, in words that name the bound.
func TestEveryKeywordAnswersWithItsFieldCode(t *testing.T) {
	body := bodyOf[keywordDocument](t, keywordSchema, true, roomy)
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
		// A length is counted in characters, not bytes.
		{`{"name":"éééé"}`, nil},
		{`{"name":"a"}`, []control.FieldError{field("/name", control.FieldTooShort, "must be at least 2 characters")}},
		{`{"name":"ab","tags":["a","b","c"]}`, []control.FieldError{field("/tags", control.FieldTooLong, "must have at most 2 items")}},
		// A collection over its size is one failure, in place of those inside it.
		{`{"name":"ab","tags":["long","b","c"]}`, []control.FieldError{field("/tags", control.FieldTooLong, "must have at most 2 items")}},
		{`{"name":"ab","tags":[]}`, []control.FieldError{field("/tags", control.FieldTooShort, "must have at least 1 item")}},
		{`{"name":"ab","tags":["a","a"]}`, []control.FieldError{field("/tags", control.FieldInvalid, "must not repeat an item")}},
		{`{"name":"ab","tags":["long",5]}`, []control.FieldError{field("/tags/0", control.FieldTooLong, "must be at most 3 characters"), field("/tags/1", control.FieldInvalidType, "must be a string")}},
		{`{"name":"ab","tags":{}}`, []control.FieldError{field("/tags", control.FieldInvalidType, "must be an array")}},
		{`{"name":"ab","nested":{}}`, []control.FieldError{field("/nested", control.FieldTooShort, "must have at least 1 member")}},
		{`{"name":"ab","nested":[]}`, []control.FieldError{field("/nested", control.FieldInvalidType, "must be an object")}},
		{`{"name":"ab","free":{}}`, []control.FieldError{field("/free", control.FieldTooShort, "must have at least 1 member")}},
		{`{"name":"ab","free":{"a":1,"b":[{"c":null}]}}`, nil},
		{`{"name":"ab","free":{"a":1,"b":2,"c":3}}`, []control.FieldError{field("/free", control.FieldTooLong, "must have at most 2 members")}},
		{`{"name":"ab","free":"x"}`, []control.FieldError{field("/free", control.FieldInvalidType, "must be an object")}},
		{`{"name":"ab","count":0}`, []control.FieldError{field("/count", control.FieldOutOfRange, "must be at least 1")}},
		{`{"name":"ab","count":10}`, []control.FieldError{field("/count", control.FieldOutOfRange, "must be at most 9")}},
		{`{"name":"ab","count":2.5}`, []control.FieldError{field("/count", control.FieldInvalidType, "must be an integer")}},
		{`{"name":"ab","count":"2"}`, []control.FieldError{field("/count", control.FieldInvalidType, "must be an integer")}},
		{`{"name":"ab","ratio":0}`, []control.FieldError{field("/ratio", control.FieldOutOfRange, "must be greater than 0")}},
		{`{"name":"ab","ratio":1}`, []control.FieldError{field("/ratio", control.FieldOutOfRange, "must be less than 1")}},
		{`{"name":"ab","ratio":true}`, []control.FieldError{field("/ratio", control.FieldInvalidType, "must be a number")}},
		{`{"name":"ab","ratio":1e400}`, []control.FieldError{field("/ratio", control.FieldOutOfRange, doubleMessage)}},
		{`{"name":"ab","share":1e39}`, []control.FieldError{field("/share", control.FieldOutOfRange, floatMessage)}},
		{`{"name":"ab","big":10000000000000000000}`, []control.FieldError{field("/big", control.FieldOutOfRange, int64Message)}},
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
		{`{"name":"ab","kind":"A"}`, []control.FieldError{field("/kind", control.FieldInvalid, `must be one of "a", "b"`)}},
		{`{"name":"ab","kind":5}`, []control.FieldError{field("/kind", control.FieldInvalidType, "must be a string")}},
		{`{"name":"ab","kind":["a"]}`, []control.FieldError{field("/kind", control.FieldInvalidType, "must be a string")}},
		{`{"name":"ab","a/b~c":1,"extra":{"deep":[1,2]}}`, []control.FieldError{field("/a~1b~0c", control.FieldNotAllowed, "is not allowed"), field("/extra", control.FieldNotAllowed, "is not allowed")}},
		// A member's name is its exact spelling.
		{`{"Name":"ab"}`, []control.FieldError{field("/Name", control.FieldNotAllowed, "is not allowed"), field("/name", control.FieldRequired, "is required")}},
		{`{"name":"ab","name":"cd"}`, []control.FieldError{field("/name", control.FieldInvalid, "is given more than once")}},
		{`{"name":"ab","free":{"a":1,"a":2}}`, []control.FieldError{field("/free/a", control.FieldInvalid, "is given more than once")}},
		{`{"name":"a\u0000"}`, []control.FieldError{field("/name", control.FieldInvalidFormat, unstorableMessage)}},
		{`{"name":"ab","free":{"a":["\ud800"]}}`, []control.FieldError{field("/free/a/0", control.FieldInvalidFormat, unstorableMessage)}},
		{`{"name":"ab","free":{"a\u0000":1}}`, []control.FieldError{field("/free/a\x00", control.FieldInvalidFormat, unstorableMessage)}},
		{"{\"name\":\"a\xff\"}", []control.FieldError{field("/name", control.FieldInvalidFormat, unstorableMessage)}},
		{`{"name":5,"kind":"c","count":0}`, []control.FieldError{
			field("/count", control.FieldOutOfRange, "must be at least 1"), field("/kind", control.FieldInvalid, `must be one of "a", "b"`), field("/name", control.FieldInvalidType, "must be a string"),
		}},
	} {
		_, fields, err := read(body, tc.document)
		if err != nil {
			t.Errorf("%s: %v", tc.document, err)
		}
		if !reflect.DeepEqual(fields, tc.want) {
			t.Errorf("%s:\nexpected %v\n     got %v", tc.document, tc.want, fields)
		}
	}
}

// What is read is the value the handler takes: a member given is set, one
// not given stays nil (which is how a PATCH tells them apart), text is
// unescaped, and each number is the Go number its member is.
func TestABodyIsReadIntoTheValueItsHandlerTakes(t *testing.T) {
	body := bodyOf[keywordDocument](t, keywordSchema, true, roomy)
	value, fields, err := read(body, ` { "name" : "a\u00e9" , "count" : 1e0 , "ratio" : 0.5, "share": 0.25, "big" : -9223372036854775808,
		"tags" : [ "\ud83d\ude00" , "b\n" ] , "when" : "2026-05-01T12:00:00+02:00", "mail": "edge@example.test",
		"nested": {"flag": true}, "free": {"list": [1.5, true, null, "x", {"deep": {}}], "": -0}, "kind": "b"} `)
	if err != nil || fields != nil {
		t.Fatal(err, fields)
	}
	got := value.(*keywordDocument)
	var want keywordDocument
	if err := json.Unmarshal([]byte(`{"name":"aé","count":1,"ratio":0.5,"share":0.25,"big":-9223372036854775808,"tags":["😀","b\n"],
		"when":"2026-05-01T12:00:00+02:00","mail":"edge@example.test","nested":{"flag":true},"free":{"list":[1.5,true,null,"x",{"deep":{}}],"":0},"kind":"b"}`), &want); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(*got, want) {
		t.Errorf("expected %+v, got %+v", want, *got)
	}
	if got.URL != nil || got.Both != nil {
		t.Errorf("members the body does not give are set: %v %v", got.URL, got.Both)
	}
	value, _, _ = read(body, `{"name":"ab","tags":[],"nested":{"flag":false}}`)
	got = value.(*keywordDocument)
	if got.Tags == nil || *got.Tags == nil || len(*got.Tags) != 0 || got.Nested == nil || got.Nested.Flag == nil || *got.Nested.Flag {
		t.Errorf("members given empty or false are not set as given: %+v", got)
	}
}

// A body is read the same however its bytes arrive: whole, one at a time,
// or in pieces that end anywhere.
func TestABodyReadsTheSameHoweverItArrives(t *testing.T) {
	body := bodyOf[keywordDocument](t, keywordSchema, true, roomy)
	long := strings.Repeat("é\\n\\ud83d\\ude00", 3000)
	for _, document := range []string{
		` {"name":"a\u00e9","count":7,"ratio":2.5e-1,"tags":["\ud83d\ude00","b"],"free":{"k\"ey":[1,{"a":null}]},"nested":{"flag":true}} `,
		`{"name":"ab","free":{"text":"` + long + `","more":[` + strings.Repeat(`"x",`, 5000) + `1]}}`,
		`{"name":"toolong","count":0,"kind":"z","tags":["a","a"],"extra":[[[1]]],"free":{"a":"\u0000"}}`,
		`{"name":"ab"} x`,
		`{"name":"ab","count":01}`,
		`{"name":"ab","free":{"a":tru}}`,
	} {
		want, wantFields, wantErr := read(body, document)
		for _, piece := range []int{1, 2, 3, 5, 7, 64, 4095, 4096, 4097} {
			report := &Report{}
			got, err := body.Decode(&pieces{text: document, size: piece}, -1, report)
			var fields []control.FieldError
			var invalid control.ValidationError
			if errors.As(report.Err(), &invalid) {
				fields = invalid.Fields
			}
			if err != wantErr || !reflect.DeepEqual(fields, wantFields) || !reflect.DeepEqual(got, want) {
				t.Errorf("%.40s in pieces of %d: expected %v %v, got %v %v", document, piece, wantErr, wantFields, err, fields)
			}
		}
		if _, err := body.Decode(iotest.DataErrReader(strings.NewReader(document)), -1, &Report{}); err != wantErr {
			t.Errorf("%.40s with its end in its last read: expected %v, got %v", document, wantErr, err)
		}
	}
}

// pieces reads text size bytes at a time.
type pieces struct {
	text string
	size int
}

func (p *pieces) Read(b []byte) (int, error) {
	if p.text == "" {
		return 0, io.EOF
	}
	n := copy(b, p.text[:min(p.size, len(p.text))])
	p.text = p.text[n:]
	return n, nil
}

// Only one JSON document, as RFC 8259 writes it, is a body.
func TestOnlyOneJSONDocumentIsABody(t *testing.T) {
	body := bodyOf[keywordDocument](t, keywordSchema, true, roomy)
	for document, want := range map[string]error{
		``:                                  ErrMissingBody,
		" \n\t":                             ErrMissingBody,
		`{"name":"ab"}`:                     nil,
		"\ufeff" + `{"name":"ab"}`:          ErrNotJSON,
		`{"name":"ab"}{}`:                   ErrSecondDocument,
		`{"name":"ab"} null`:                ErrSecondDocument,
		`{"name":"ab"`:                      ErrNotJSON,
		`{"name":"ab",}`:                    ErrNotJSON,
		`{"name" "ab"}`:                     ErrNotJSON,
		`{name:"ab"}`:                       ErrNotJSON,
		`{'name':'ab'}`:                     ErrNotJSON,
		`{"name":"a` + "\n" + `b"}`:         ErrNotJSON,
		`{"name":"a\x"}`:                    ErrNotJSON,
		`{"name":"a\u12"}`:                  ErrNotJSON,
		`{"name":"ab","count":+1}`:          ErrNotJSON,
		`{"name":"ab","count":01}`:          ErrNotJSON,
		`{"name":"ab","count":1.}`:          ErrNotJSON,
		`{"name":"ab","count":.5}`:          ErrNotJSON,
		`{"name":"ab","count":1e}`:          ErrNotJSON,
		`{"name":"ab","count":-}`:           ErrNotJSON,
		`{"name":"ab","count":0x10}`:        ErrNotJSON,
		`{"name":"ab","count":NaN}`:         ErrNotJSON,
		`{"name":"ab","count":Infinity}`:    ErrNotJSON,
		`{"name":"ab","nested":{"flag":T}}`: ErrNotJSON,
		`{"name":"ab","free":{"a":nul}}`:    ErrNotJSON,
		`{"name":"ab","free":{"a":truex}}`:  ErrNotJSON,
		`{"name":"ab","free":{"a":[1,]}}`:   ErrNotJSON,
		`{"name":"ab","free":{"a":[1 2]}}`:  ErrNotJSON,
		`{"name":"ab","free":{"a":[}}`:      ErrNotJSON,
		`{"name":"ab","extra":[1,}`:         ErrNotJSON,
		`{"name":"ab","extra":{"a":}}`:      ErrNotJSON,
		`{"name":"ab","extra":"a\qb"}`:      ErrNotJSON,
		`{"name":"ab","extra":/**/1}`:       ErrNotJSON,
		`[{"name":"ab"}]`:                   nil,
		`"name"`:                            nil,
		`null`:                              nil,
	} {
		_, fields, err := read(body, document)
		if err != want {
			t.Errorf("%q: expected %v, got %v", document, want, err)
		}
		// A document that is JSON and not an object is a member of the
		// wrong type, at the root.
		if strings.HasPrefix(document, "[") || strings.HasPrefix(document, `"`) || document == "null" {
			if len(fields) != 1 || fields[0].Path != "" || fields[0].Code != control.FieldInvalidType {
				t.Errorf("%q: expected one invalid_type at the root, got %v", document, fields)
			}
		}
	}
}

// A body is refused at the first byte, value or level over its limits,
// wherever that is: in a member read, in one read past, or in white space.
func TestABodyOverALimitIsRefusedWhereItCrossesIt(t *testing.T) {
	limits := Limits{Bytes: 64, Values: 6, Depth: 3}
	body := bodyOf[keywordDocument](t, keywordSchema, true, limits)
	for document, want := range map[string]error{
		`{"name":"ab","tags":["a","b"],"count":1}`:                     nil, // 6 values: the document, name, tags, two items, count
		`{"name":"ab","tags":["a","b"],"count":1,"big":2}`:             ErrTooManyValues,
		`{"name":"ab","extra":[1,2,3,4]}`:                              ErrTooManyValues,
		`{"name":"ab","free":{"a":1,"b":2,"c":3,"d":4}}`:               ErrTooManyValues,
		`{"name":"ab","free":{"a":{"b":1}}}`:                           nil, // depth 3
		`{"name":"ab","free":{"a":{"b":[]}}}`:                          nil,
		`{"name":"ab","free":{"a":{"b":[1]}}}`:                         ErrTooDeep,
		`{"name":"ab","extra":[[[1]]]}`:                                ErrTooDeep,
		`{"name":"ab","count":[[[1]]]}`:                                ErrTooDeep,
		`{"name":"ab"}` + strings.Repeat(" ", 64-len(`{"name":"ab"}`)): nil,
		`{"name":"ab"}` + strings.Repeat(" ", 65-len(`{"name":"ab"}`)): ErrTooManyBytes,
		`{"name":"` + strings.Repeat("a", 64) + `"}`:                   ErrTooManyBytes,
		`{"name":"ab","extra":"` + strings.Repeat("a", 64) + `"}`:      ErrTooManyBytes,
		strings.Repeat(" ", 65):                                        ErrTooManyBytes,
		`{"name":"ab","nested":` + strings.Repeat("[", 9) + `1`:        ErrTooDeep,
		`{"name":"ab","free":{"a":` + strings.Repeat(`{"a":`, 4) + `1`: ErrTooDeep,
	} {
		for _, declared := range []int64{int64(len(document)), -1} {
			_, err := body.Decode(strings.NewReader(document), declared, &Report{})
			if err != want {
				t.Errorf("%q declared %d: expected %v, got %v", document, declared, want, err)
			}
		}
	}
}

// A body over its limit of bytes is refused having read no more than one
// byte past it, however much more the client sends.
func TestNoMoreThanTheLimitIsReadOfABody(t *testing.T) {
	body := bodyOf[keywordDocument](t, keywordSchema, true, Limits{Bytes: 10_000, Values: 1 << 20, Depth: 8})
	for _, document := range []string{
		`{"name":"` + strings.Repeat("a", 1<<20) + `"}`,
		`{"name":"ab","extra":[` + strings.Repeat("1,", 1<<20) + `1]}`,
		strings.Repeat(" ", 1<<20),
	} {
		source := &counted{Reader: strings.NewReader(document)}
		if _, err := body.Decode(source, -1, &Report{}); err != ErrTooManyBytes {
			t.Errorf("%.20s: expected %v, got %v", document, ErrTooManyBytes, err)
		}
		if source.read > 10_001 {
			t.Errorf("%.20s: %d bytes were read of a body limited to 10,000", document, source.read)
		}
	}
}

type counted struct {
	io.Reader
	read int
}

func (c *counted) Read(p []byte) (int, error) {
	n, err := c.Reader.Read(p)
	c.read += n
	return n, err
}

// A body that cannot be read to its end is not a body: an error of the
// connection is not the end of the document.
func TestABodyThatStopsIsUnreadable(t *testing.T) {
	body := bodyOf[keywordDocument](t, keywordSchema, true, roomy)
	for _, document := range []string{``, `{"name":"ab"`, `{"name":"ab"}`, `{"name":"ab"}  `} {
		source := io.MultiReader(strings.NewReader(document), iotest.ErrReader(errors.New("the connection reset")))
		if _, err := body.Decode(source, -1, &Report{}); err != ErrUnreadableBody {
			t.Errorf("%q then a failed read: expected %v, got %v", document, ErrUnreadableBody, err)
		}
	}
}

// The failures listed are capped, and the cap never turns a refusal into
// an acceptance: a body with more failures than are listed is refused and
// says its list is cut short.
func TestTheListOfFailuresIsCappedAndStillRefuses(t *testing.T) {
	type many struct {
		Items []string        `json:"items"`
		Free  *map[string]any `json:"free,omitempty"`
	}
	body := bodyOf[many](t, `{"type":"object","required":["items"],"properties":{
		"items":{"type":"array","maxItems":5000,"items":{"type":"string","maxLength":1}},
		"free":{"type":"object","additionalProperties":true}}}`, true, roomy)
	_, _, err := read(body, `{"items":[`+strings.Repeat(`"long",`, 4000)+`"long"]}`)
	if err != nil {
		t.Fatal(err)
	}
	report := &Report{}
	if _, err := body.Decode(strings.NewReader(`{"items":[`+strings.Repeat(`"long",`, 4000)+`"long"]}`), -1, report); err != nil {
		t.Fatal(err)
	}
	var invalid control.ValidationError
	if !errors.As(report.Err(), &invalid) || len(invalid.Fields) != MaxReportedFields || !invalid.Truncated {
		t.Fatalf("expected %d fields and a cut list, got %d, cut %v", MaxReportedFields, len(invalid.Fields), invalid.Truncated)
	}
	// A single failure whose pointer is too long to list still refuses.
	report = &Report{}
	name := strings.Repeat("k", MaxReportedPointerBytes+1)
	if _, err := body.Decode(strings.NewReader(`{"items":[],"free":{"`+name+`":"\u0000"}}`), -1, report); err != nil {
		t.Fatal(err)
	}
	if !errors.As(report.Err(), &invalid) || len(invalid.Fields) != 0 || !invalid.Truncated {
		t.Fatalf("expected a refusal with no field listed, got %v", report.Err())
	}
	// So does one deep under a pointer too long to list.
	report = &Report{}
	if _, err := body.Decode(strings.NewReader(`{"items":[],"free":{"`+name+`":{"a":["\u0000"]},"ok":1}}`), -1, report); err != nil {
		t.Fatal(err)
	}
	if !errors.As(report.Err(), &invalid) || len(invalid.Fields) != 0 || !invalid.Truncated {
		t.Fatalf("expected a refusal with no field listed, got %v", report.Err())
	}
	// The pointers listed together stay within their bound.
	report = &Report{}
	half := strings.Repeat("k", MaxReportedPointerBytes/2)
	if _, err := body.Decode(strings.NewReader(`{"items":[],"free":{"a`+half+`":"\u0000","b`+half+`":"\u0000","c":"\u0000"}}`), -1, report); err != nil {
		t.Fatal(err)
	}
	if !errors.As(report.Err(), &invalid) || len(invalid.Fields) != 2 || !invalid.Truncated {
		t.Fatalf("expected two fields and a cut list, got %d, cut %v", len(invalid.Fields), invalid.Truncated)
	}
}

// An integer is the integer its text is, however it is written, and never
// costs more than its digits to read.
func TestAnIntegerIsReadFromItsTextAlone(t *testing.T) {
	for text, want := range map[string]struct {
		integer int64
		verdict int
	}{
		"0":                                  {0, anInteger},
		"-0":                                 {0, anInteger},
		"0.0":                                {0, anInteger},
		"0e99999999999":                      {0, anInteger},
		"-0.000e-99999999999":                {0, anInteger},
		"7":                                  {7, anInteger},
		"-7":                                 {-7, anInteger},
		"1.0":                                {1, anInteger},
		"1.000000000000000000":               {1, anInteger},
		"10e-1":                              {1, anInteger},
		"1e0":                                {1, anInteger},
		"1E+2":                               {100, anInteger},
		"1.5e1":                              {15, anInteger},
		"0.00015e5":                          {15, anInteger},
		"1500e-2":                            {15, anInteger},
		"1.5":                                {0, notAnInteger},
		"15e-2":                              {0, notAnInteger},
		"1e-1":                               {0, notAnInteger},
		"0.1e0":                              {0, notAnInteger},
		"1e-99999999999":                     {0, notAnInteger},
		"1e-9999999999999999999999999999999": {0, notAnInteger},
		"9223372036854775807":                {9223372036854775807, anInteger},
		"-9223372036854775808":               {-9223372036854775808, anInteger},
		"9223372036854775808":                {0, beyondInt64},
		"-9223372036854775809":               {0, beyondInt64},
		"9223372036854775807.0":              {9223372036854775807, anInteger},
		"922337203685477580.7e1":             {9223372036854775807, anInteger},
		"92233720368547758070e-1":            {9223372036854775807, anInteger},
		"0.9223372036854775807e19":           {9223372036854775807, anInteger},
		"9.223372036854775808e18":            {0, beyondInt64},
		"1e18":                               {1000000000000000000, anInteger},
		"1e19":                               {0, beyondInt64},
		"1e99999999999":                      {0, beyondInt64},
		"1e9999999999999999999999999999999":  {0, beyondInt64},
		"18446744073709551616":               {0, beyondInt64},
		"18446744073709551617":               {0, beyondInt64},
		"100000000000000000000e-20":          {1, anInteger},
		"0.00000000000000000001e20":          {1, anInteger},
		"12345678901234567890123e-10":        {0, notAnInteger},
		"12345678901234567890000e-4":         {1234567890123456789, anInteger},
	} {
		integer, verdict := integerOf([]byte(text))
		if integer != want.integer || verdict != want.verdict {
			t.Errorf("%s: expected %d (%d), got %d (%d)", text, want.integer, want.verdict, integer, verdict)
		}
		// Where the standard library reads the text as an integer, so does this.
		if exact, err := strconv.ParseInt(text, 10, 64); err == nil && (verdict != anInteger || integer != exact) {
			t.Errorf("%s: the standard library reads %d", text, exact)
		}
	}
	// A long exponent or mantissa costs its length, not its magnitude.
	huge := []byte("1e" + strings.Repeat("9", 1<<20))
	if allocs := testing.AllocsPerRun(10, func() { integerOf(huge) }); allocs != 0 {
		t.Errorf("reading an integer allocates %v times", allocs)
	}
}

// The frozen agent contract only reads: a member's type and the text a
// store can hold are held to, what the schema says of its values is not,
// and null is no value.
func TestTheFrozenContractReadsWithoutHoldingToTheSchema(t *testing.T) {
	body := bodyOf[keywordDocument](t, keywordSchema, false, roomy)
	value, fields, err := read(body, `{"count":0,"kind":"z","tags":["a","a"],"nested":{},"free":null,"url":"not a url","unknown":{"a":[1]},"big":null,"when":"2026-05-01T00:00:00Z"}`)
	if err != nil || fields != nil {
		t.Fatal(err, fields)
	}
	got := value.(*keywordDocument)
	if got.Name != "" || *got.Count != 0 || *got.Kind != "z" || len(*got.Tags) != 2 || got.Free != nil || got.Big != nil || *got.URL != "not a url" || got.When.Year() != 2026 {
		t.Errorf("read %+v", got)
	}
	for document, want := range map[string]control.FieldError{
		`{"count":"1"}`:          field("/count", control.FieldInvalidType, "must be an integer"),
		`{"count":1.5}`:          field("/count", control.FieldInvalidType, "must be an integer"),
		`{"name":"a\u0000"}`:     field("/name", control.FieldInvalidFormat, unstorableMessage),
		`{"name":"a","name":""}`: field("/name", control.FieldInvalid, "is given more than once"),
		`{"when":"yesterday"}`:   field("/when", control.FieldInvalidFormat, "must be an RFC 3339 date-time"),
		`{"tags":["a","b","c"]}`: field("/tags", control.FieldTooLong, "must have at most 2 items"),
		`{"free":{"a":1e999}}`:   field("/free/a", control.FieldOutOfRange, doubleMessage),
	} {
		if _, fields, err := read(body, document); err != nil || !reflect.DeepEqual(fields, []control.FieldError{want}) {
			t.Errorf("%s: expected %v, got %v %v", document, want, fields, err)
		}
	}
}

// A schema that says what a request cannot be read by does not compile, so
// the server does not start with a keyword it would ignore.
func TestASchemaARequestCannotBeReadByDoesNotCompile(t *testing.T) {
	type one struct {
		A *string `json:"a,omitempty"`
	}
	for _, schema := range []string{
		`{"type":"object","properties":{"a":{"oneOf":[{"type":"string"},{"type":"integer"}]}}}`,
		`{"type":"object","properties":{"a":{"anyOf":[{"type":"string"}]}}}`,
		`{"type":"object","properties":{"a":{"type":["string","null"]}}}`,
		`{"type":"object","properties":{"a":{"type":"string","nullable":true}}}`,
		`{"type":"object","properties":{"a":{"type":"string","pattern":"(","maxLength":9}}}`,
		`{"type":"object","properties":{"a":{"type":"string","pattern":"^a{64}$","maxLength":64}}}`,
		`{"type":"object","properties":{"a":{"type":"string","format":"uri"}}}`,
		`{"type":"object","properties":{"a":{"type":"string","format":"uuid"}}}`,
		`{"type":"object","properties":{"a":{"type":"string","enum":["a",1]}}}`,
		`{"type":"object","properties":{"a":{"type":"string","const":"a"}}}`,
		`{"type":"object","properties":{"a":{"type":"integer"}}}`,
		`{"type":"object","properties":{"a":{"type":"string"},"b":{"type":"string"}}}`,
		`{"type":"object","properties":{"b":{"type":"string"}}}`,
		`{"type":"object","required":["b"],"properties":{"a":{"type":"string"}}}`,
		`{"type":"object","additionalProperties":{"type":"string"},"properties":{"a":{"type":"string"}}}`,
		`{"type":"object","properties":{"a":{"type":"string"}},"patternProperties":{"^x":{"type":"string"}}}`,
		`{"type":"object","properties":{"a":{"type":"string"}},"not":{"required":["a"]}}`,
		`{"type":"array","items":{"type":"string"}}`,
		`{"properties":{"a":{"type":"string"}}}`,
	} {
		var parsed openapi3.Schema
		if err := json.Unmarshal([]byte(schema), &parsed); err != nil {
			t.Fatalf("%s: %v", schema, err)
		}
		if _, err := compile(&parsed, reflect.TypeFor[one](), true, "test"); err == nil {
			t.Errorf("%s compiles", schema)
		}
	}
}

// Parameters are held to their schemas as text.
func TestAParameterIsHeldToItsSchemaAsText(t *testing.T) {
	array := true
	for _, tc := range []struct {
		schema string
		values []string
		want   []control.FieldError
	}{
		{`{"type":"integer","minimum":1,"maximum":100}`, []string{"100"}, nil},
		{`{"type":"integer","minimum":1,"maximum":100}`, []string{"0"}, []control.FieldError{field("/p", control.FieldOutOfRange, "must be at least 1")}},
		{`{"type":"integer","minimum":1,"maximum":100}`, []string{"1.0"}, []control.FieldError{field("/p", control.FieldInvalidType, "must be an integer")}},
		{`{"type":"integer","minimum":1,"maximum":100}`, []string{""}, []control.FieldError{field("/p", control.FieldInvalidType, "must be an integer")}},
		{`{"type":"boolean"}`, []string{"true"}, nil},
		{`{"type":"boolean"}`, []string{"yes"}, []control.FieldError{field("/p", control.FieldInvalidType, "must be true or false")}},
		{`{"type":"string","enum":["a","b"]}`, []string{"c"}, []control.FieldError{field("/p", control.FieldInvalid, `must be one of "a", "b"`)}},
		{`{"type":"string","maxLength":2}`, []string{"éé"}, nil},
		{`{"type":"string","maxLength":2}`, []string{"abc"}, []control.FieldError{field("/p", control.FieldTooLong, "must be at most 2 characters")}},
		{`{"type":"string","format":"date-time"}`, []string{"2026-05-01T00:00:00Z"}, nil},
		{`{"type":"string","format":"date-time"}`, []string{"2026-05-01"}, []control.FieldError{field("/p", control.FieldInvalidFormat, "must be an RFC 3339 date-time")}},
		{`{"type":"string"}`, []string{"a\x00"}, []control.FieldError{field("/p", control.FieldInvalidFormat, unstorableMessage)}},
		{`{"type":"string"}`, nil, []control.FieldError{field("/p", control.FieldRequired, "is required")}},
		{`{"type":"array","maxItems":3,"items":{"type":"string","enum":["a","b"]}}`, []string{"a", "c", "b"}, []control.FieldError{field("/p/1", control.FieldInvalid, `must be one of "a", "b"`)}},
	} {
		var schema openapi3.Schema
		if err := json.Unmarshal([]byte(tc.schema), &schema); err != nil {
			t.Fatal(err)
		}
		parameter, err := compileParameter(&openapi3.Parameter{Name: "p", In: openapi3.ParameterInQuery, Required: true, Explode: &array, Schema: schema.NewRef()}, true)
		if err != nil {
			t.Fatalf("%s: %v", tc.schema, err)
		}
		report := &Report{}
		parameter.Check(tc.values, report)
		var fields []control.FieldError
		var invalid control.ValidationError
		if errors.As(report.Err(), &invalid) {
			fields = invalid.Fields
		}
		if !reflect.DeepEqual(fields, tc.want) {
			t.Errorf("%s %q: expected %v, got %v", tc.schema, tc.values, tc.want, fields)
		}
	}
	// The edge reads a parameter from the path, the query and the headers.
	if _, err := compileParameter(&openapi3.Parameter{Name: "p", In: openapi3.ParameterInCookie, Schema: openapi3.NewStringSchema().NewRef()}, true); err == nil {
		t.Error("a parameter carried in a cookie compiles")
	}
}

// A pointer names each member as RFC 6901 writes it, wherever it is.
func TestAFailureIsReportedAtItsPointer(t *testing.T) {
	type deep struct {
		Free *map[string]any `json:"free,omitempty"`
		List *[]struct {
			Names []string `json:"names"`
		} `json:"list,omitempty"`
	}
	body := bodyOf[deep](t, `{"type":"object","properties":{"free":{"type":"object","additionalProperties":true},
		"list":{"type":"array","maxItems":20,"items":{"type":"object","required":["names"],"properties":{"names":{"type":"array","maxItems":20,"items":{"type":"string","maxLength":1}}}}}}}`, true, roomy)
	var items bytes.Buffer
	for i := range 12 {
		fmt.Fprintf(&items, `{"names":["a","b","c","d","e","f","g","h","i","j","k","%s"]},`, strings.Repeat("x", 1+i%2))
	}
	_, fields, err := read(body, `{"list":[`+items.String()+`{}],"free":{"a/b":{"~":[0,[1,"\u0000"]]},"":{"":"\u0000"}}}`)
	if err != nil {
		t.Fatal(err)
	}
	want := []control.FieldError{
		field("/free//", control.FieldInvalidFormat, unstorableMessage),
		field("/free/a~1b/~0/1/1", control.FieldInvalidFormat, unstorableMessage),
		field("/list/1/names/11", control.FieldTooLong, "must be at most 1 character"),
		field("/list/11/names/11", control.FieldTooLong, "must be at most 1 character"),
		field("/list/12/names", control.FieldRequired, "is required"),
		field("/list/3/names/11", control.FieldTooLong, "must be at most 1 character"),
		field("/list/5/names/11", control.FieldTooLong, "must be at most 1 character"),
		field("/list/7/names/11", control.FieldTooLong, "must be at most 1 character"),
		field("/list/9/names/11", control.FieldTooLong, "must be at most 1 character"),
	}
	if !reflect.DeepEqual(fields, want) {
		t.Errorf("expected %v\n     got %v", want, fields)
	}
}
