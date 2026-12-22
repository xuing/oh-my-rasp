package plan

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/getkin/kin-openapi/openapi3"
	openapi_types "github.com/oapi-codegen/runtime/types"
	"github.com/ohmyrasp/control-plane/internal/control"
)

// The plan is the only reader of a request. These tests hold it to two
// independent ones, which no request reaches: the kin-openapi schema
// engine, for which members of a document break its schema and how, and
// encoding/json, for the value a document that breaks nothing is. The
// documents are generated from the contract: for every request body, the
// smallest and the largest its schema allows, and every value at and past
// the edge of every keyword of every member.

// TestThePlanAndTheSchemaEngineGiveOneVerdict runs every generated
// document of every request body through both.
func TestThePlanAndTheSchemaEngineGiveOneVerdict(t *testing.T) {
	doc := contract(t)
	documents, refused := 0, 0
	for _, r := range routes(t, doc) {
		if r.body == nil {
			continue
		}
		// Every body is held to its whole schema here, the agents' too:
		// their schemas are schemas all the same.
		strict := true
		op, err := compileOperation(doc, r.method, r.pattern, r.body, &strict)
		if err != nil {
			t.Fatal(err)
		}
		schema := doc.Paths.Value(r.pattern).GetOperation(r.method).RequestBody.Value.Content.Get("application/json").Schema.Value
		for _, value := range corpus(t, schema) {
			document, err := json.Marshal(value)
			if err != nil {
				t.Fatal(err)
			}
			documents++
			report := &Report{}
			// The corpus tests what the schema says, so it is read with
			// room for the largest collection past its size.
			body := *op.Body
			body.Limits = Limits{Bytes: 64 << 20, Values: 1 << 24, Depth: 64}
			read, err := body.Decode(bytes.NewReader(document), int64(len(document)), report)
			if err != nil {
				t.Errorf("%s: %.200s: %v", r.name, document, err)
				continue
			}
			got := fieldsOf(report)
			want := engineVerdict(t, schema, document)
			if diff := compareVerdicts(got, want); diff != "" {
				t.Errorf("%s: %.300s\n%s", r.name, document, diff)
				continue
			}
			if len(got) > 0 {
				refused++
				continue
			}
			// What the plan read is what encoding/json reads.
			decoded := reflect.New(r.body)
			if err := json.Unmarshal(document, decoded.Interface()); err != nil {
				t.Errorf("%s: %.200s: accepted, and encoding/json cannot read it: %v", r.name, document, err)
			} else if !reflect.DeepEqual(read, decoded.Interface()) {
				t.Errorf("%s: %.200s:\n   the plan read %+v\nencoding/json %+v", r.name, document, read, decoded.Interface())
			}
		}
	}
	t.Logf("%d documents, %d of them refused", documents, refused)
	if documents < 5000 || refused < documents/3 || refused == documents {
		t.Errorf("the corpus is not the one this test means: %d documents, %d refused", documents, refused)
	}
}

func fieldsOf(report *Report) []control.FieldError {
	var invalid control.ValidationError
	if errors.As(report.Err(), &invalid) {
		if invalid.Truncated {
			return append(invalid.Fields, control.FieldError{Path: "(more)"})
		}
		return invalid.Fields
	}
	return nil
}

// compareVerdicts says how the plan's verdict differs from the engine's,
// "" when it does not. They are one verdict when they refuse the same
// members, each for a reason the engine also gives: the engine lists every
// keyword a member breaks and the plan the most basic one. A collection
// past its size is, to the plan, one failure in place of those inside it,
// which it does not read.
func compareVerdicts(got []control.FieldError, want []control.FieldError) string {
	var hidden []string
	for _, field := range got {
		if field.Code == control.FieldTooLong && strings.HasPrefix(field.Message, "must have at most") {
			hidden = append(hidden, field.Path+"/")
		}
	}
	reasons := map[string][]control.FieldError{}
	for _, field := range want {
		if !slices.ContainsFunc(hidden, func(prefix string) bool { return strings.HasPrefix(field.Path, prefix) }) {
			reasons[field.Path] = append(reasons[field.Path], field)
		}
	}
	var diff []string
	for _, field := range got {
		if !slices.Contains(reasons[field.Path], field) {
			diff = append(diff, fmt.Sprintf("the plan alone: %v (the engine: %v)", field, reasons[field.Path]))
		}
		delete(reasons, field.Path)
	}
	for _, path := range slices.Sorted(maps.Keys(reasons)) {
		diff = append(diff, fmt.Sprintf("the engine alone: %v", reasons[path]))
	}
	return strings.Join(diff, "\n")
}

// engineFormats checks each format the contract names as the Go type its
// member is read into reads it.
var engineFormats = []openapi3.SchemaValidationOption{
	openapi3.WithStringFormatValidator("date-time", openapi3.NewCallbackValidator(func(value string) error {
		return new(time.Time).UnmarshalText([]byte(value))
	})),
	openapi3.WithStringFormatValidator("email", openapi3.NewCallbackValidator(func(value string) error {
		quoted, err := json.Marshal(value)
		if err != nil {
			return err
		}
		return new(openapi_types.Email).UnmarshalJSON(quoted)
	})),
	openapi3.WithStringFormatValidator("uri", openapi3.NewCallbackValidator(control.ValidateHTTPURL)),
}

// engineVerdict is every member of document the kin-openapi schema engine
// says breaks schema, in the codes and words the API answers with.
func engineVerdict(t *testing.T, schema *openapi3.Schema, document []byte) []control.FieldError {
	t.Helper()
	decoder := json.NewDecoder(bytes.NewReader(document))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		t.Fatal(err)
	}
	options := append([]openapi3.SchemaValidationOption{openapi3.VisitAsRequest(), openapi3.MultiErrors()}, engineFormats...)
	var fields []control.FieldError
	describeViolations(t, schema.VisitJSON(value, options...), &fields)
	return fields
}

func describeViolations(t *testing.T, err error, fields *[]control.FieldError) {
	t.Helper()
	switch violation := err.(type) {
	case nil:
	case openapi3.MultiError:
		for _, each := range violation {
			describeViolations(t, each, fields)
		}
	case *openapi3.SchemaError:
		var causes openapi3.MultiError
		if violation.Origin != nil && errors.As(violation.Origin, &causes) {
			describeViolations(t, causes, fields)
			return
		}
		*fields = append(*fields, describeViolation(violation)...)
	default:
		t.Fatalf("the schema engine failed: %v", err)
	}
}

// describeViolation is the member one failed keyword names, with the
// keyword's field code and words.
func describeViolation(violation *openapi3.SchemaError) []control.FieldError {
	pointer := ""
	for _, part := range violation.JSONPointer() {
		pointer += Pointer(part)
	}
	schema := violation.Schema
	refuse := func(code string, format string, args ...any) []control.FieldError {
		return []control.FieldError{{Path: pointer, Code: code, Message: fmt.Sprintf(format, args...)}}
	}
	number := func(value float64) string { return strconv.FormatFloat(value, 'f', -1, 64) }
	typeName := map[string]string{
		openapi3.TypeString: "a string", openapi3.TypeInteger: "an integer", openapi3.TypeNumber: "a number",
		openapi3.TypeBoolean: "true or false", openapi3.TypeArray: "an array", openapi3.TypeObject: "an object",
	}[schema.Type.Slice()[0]]
	switch violation.SchemaField {
	case "required":
		return refuse(control.FieldRequired, "is required")
	case "properties":
		// A member additionalProperties: false refuses: the engine reports
		// it at the object, so each member the schema does not name is.
		var fields []control.FieldError
		object, _ := violation.Value.(map[string]any)
		for name := range object {
			if _, named := schema.Properties[name]; !named {
				fields = append(fields, control.FieldError{Path: pointer + Pointer(name), Code: control.FieldNotAllowed, Message: "is not allowed"})
			}
		}
		return fields
	}
	if violation.Value == nil {
		return refuse(control.FieldInvalidType, "must not be null")
	}
	switch violation.SchemaField {
	case "type", "nullable":
		return refuse(control.FieldInvalidType, "must be %s", typeName)
	case "minLength":
		return refuse(control.FieldTooShort, "must be at least %s", count(int(schema.MinLength), "character"))
	case "maxLength":
		return refuse(control.FieldTooLong, "must be at most %s", count(int(*schema.MaxLength), "character"))
	case "minItems":
		return refuse(control.FieldTooShort, "must have at least %s", count(int(schema.MinItems), "item"))
	case "maxItems":
		return refuse(control.FieldTooLong, "must have at most %s", count(int(*schema.MaxItems), "item"))
	case "minProperties":
		return refuse(control.FieldTooShort, "must have at least %s", count(int(schema.MinProps), "member"))
	case "maxProperties":
		return refuse(control.FieldTooLong, "must have at most %s", count(int(*schema.MaxProps), "member"))
	case "minimum":
		return refuse(control.FieldOutOfRange, "must be at least %s", number(*schema.Min))
	case "maximum":
		return refuse(control.FieldOutOfRange, "must be at most %s", number(*schema.Max))
	case "exclusiveMinimum":
		return refuse(control.FieldOutOfRange, "must be greater than %s", number(*schema.ExclusiveMin.Value))
	case "exclusiveMaximum":
		return refuse(control.FieldOutOfRange, "must be less than %s", number(*schema.ExclusiveMax.Value))
	case "pattern":
		return refuse(control.FieldInvalidFormat, "is not in the expected format")
	case "format":
		if _, text := violation.Value.(string); !text {
			// The engine holds a number to its format's size.
			return refuse(control.FieldOutOfRange, "%s", map[string]string{openapi3.TypeInteger: int64Message, openapi3.TypeNumber: doubleMessage}[schema.Type.Slice()[0]])
		}
		return refuse(control.FieldInvalidFormat, "%s", formats[schema.Format].message)
	case "enum":
		// The engine checks an enum before the type; a value of another
		// JSON type is answered as one, as it is where there is no enum.
		if _, text := violation.Value.(string); !text {
			return refuse(control.FieldInvalidType, "must be %s", typeName)
		}
		allowed := make([]string, 0, len(schema.Enum))
		for _, value := range schema.Enum {
			encoded, _ := json.Marshal(value)
			allowed = append(allowed, string(encoded))
		}
		return refuse(control.FieldInvalid, "must be one of %s", strings.Join(allowed, ", "))
	case "uniqueItems":
		return refuse(control.FieldInvalid, "must not repeat an item")
	}
	return refuse(control.FieldInvalid, "is invalid (%s)", violation.SchemaField)
}

// corpus is the documents generated from schema, the schema of a request
// body: the smallest it allows, the largest, and, for every value its
// members and their members describe, that value replaced by each value at
// and past the edge of each of its keywords and by one of each other JSON
// type, in a document otherwise whole.
func corpus(t *testing.T, schema *openapi3.Schema) []any {
	t.Helper()
	g := generator{t: t}
	documents := []any{g.sample(schema, smallest), g.sample(schema, whole), g.sample(schema, largest)}
	return append(documents, g.edges(schema)...)
}

type generator struct{ t *testing.T }

// The sizes of a sample.
const (
	// smallest gives only what the schema requires.
	smallest = iota
	// whole gives every member, each as small as it may be.
	whole
	// largest gives every member at its largest: each string at its
	// maxLength, each array at its maxItems.
	largest
)

func (g generator) flat(schema *openapi3.Schema) *openapi3.Schema {
	g.t.Helper()
	flat, err := flatten(schema)
	if err != nil {
		g.t.Fatal(err)
	}
	return flat
}

// sample is a value schema allows, of size.
func (g generator) sample(schema *openapi3.Schema, size int) any {
	g.t.Helper()
	schema = g.flat(schema)
	switch {
	case schema.Type.Is(openapi3.TypeObject) && len(schema.Properties) == 0:
		object := map[string]any{}
		members := int(schema.MinProps)
		if size == largest && schema.MaxProps != nil {
			members = int(*schema.MaxProps)
		} else if size != smallest {
			members = max(members, 1)
		}
		for i := range members {
			object["k"+strconv.Itoa(i)] = []any{float64(i), "text", true, nil, map[string]any{"deep": []any{}}}
		}
		return object
	case schema.Type.Is(openapi3.TypeObject):
		object := map[string]any{}
		for name, member := range schema.Properties {
			if size != smallest || slices.Contains(schema.Required, name) {
				object[name] = g.sample(member.Value, size)
			}
		}
		for _, name := range slices.Sorted(maps.Keys(schema.Properties)) {
			if len(object) >= int(schema.MinProps) {
				break
			}
			object[name] = g.sample(schema.Properties[name].Value, size)
		}
		return object
	case schema.Type.Is(openapi3.TypeArray):
		items := int(schema.MinItems)
		if size == largest && schema.MaxItems != nil {
			items = int(*schema.MaxItems)
		} else if size != smallest {
			items = max(items, 1)
		}
		return g.items(schema, items, size)
	case schema.Type.Is(openapi3.TypeString):
		text := g.text(schema)
		if size == largest && schema.MaxLength != nil && len(schema.Enum) == 0 {
			return g.stretch(schema, text, int(*schema.MaxLength))
		}
		return text
	case schema.Type.Is(openapi3.TypeInteger), schema.Type.Is(openapi3.TypeNumber):
		low := 1.0
		switch {
		case size == largest && schema.Max != nil:
			low = *schema.Max
		case schema.Min != nil:
			low = *schema.Min
		case schema.ExclusiveMin.Value != nil && schema.Max != nil:
			low = (*schema.ExclusiveMin.Value + *schema.Max) / 2
		case schema.ExclusiveMin.Value != nil:
			low = *schema.ExclusiveMin.Value + 1
		}
		if schema.Type.Is(openapi3.TypeInteger) {
			return int64(low)
		}
		return low
	case schema.Type.Is(openapi3.TypeBoolean):
		return size == largest
	}
	g.t.Fatalf("no sample of a schema of type %v", schema.Type)
	return nil
}

// items is an array of count items schema allows, different from each
// other where they can be.
func (g generator) items(schema *openapi3.Schema, count int, size int) []any {
	item := g.flat(schema.Items.Value)
	items := make([]any, 0, count)
	for i := range count {
		value := g.sample(item, size)
		if text, isText := value.(string); isText {
			switch different := g.stretch(item, text+strconv.Itoa(i), len([]rune(text))); {
			case len(item.Enum) > 0:
				value = item.Enum[i%len(item.Enum)]
			case size != largest && g.allows(item, text+strconv.Itoa(i)):
				value = text + strconv.Itoa(i)
			case g.allows(item, different):
				value = different
			}
		}
		items = append(items, value)
	}
	return items
}

// text is a string schema allows.
func (g generator) text(schema *openapi3.Schema) string {
	g.t.Helper()
	if len(schema.Enum) > 0 {
		return schema.Enum[0].(string)
	}
	for _, sample := range []string{"edge", "2026-05-01T00:00:00Z", "edge@example.test", "https://example.test/edge", "1.0.0", "EDGE", "e"} {
		for len(sample) < int(schema.MinLength) {
			sample += "-"
		}
		if g.allows(schema, sample) {
			return sample
		}
	}
	g.t.Fatalf("no sample text is allowed by a string of format %q and pattern %q", schema.Format, schema.Pattern)
	return ""
}

// allows reports whether a string schema allows text.
func (g generator) allows(schema *openapi3.Schema, text string) bool {
	return schema.VisitJSON(text, engineFormats...) == nil
}

// stretch is text made length characters long: cut, or its last character
// repeated, or, where the schema does not allow that, its first repeated
// before it.
func (g generator) stretch(schema *openapi3.Schema, text string, length int) string {
	characters := []rune(text)
	if length <= len(characters) {
		return string(characters[len(characters)-length:])
	}
	more := length - len(characters)
	if after := text + strings.Repeat(string(characters[len(characters)-1]), more); g.allows(schema, after) || length > 1<<16 {
		return after
	}
	return strings.Repeat(string(characters[0]), more) + text
}

// edges is, for each value schema and its members describe, a whole sample
// of schema with that value replaced by each of its alternatives.
func (g generator) edges(schema *openapi3.Schema) []any {
	schema = g.flat(schema)
	values := g.alternatives(schema)
	switch {
	case schema.Type.Is(openapi3.TypeObject):
		for _, name := range slices.Sorted(maps.Keys(schema.Properties)) {
			for _, member := range g.edges(schema.Properties[name].Value) {
				object := g.sample(schema, whole).(map[string]any)
				object[name] = member
				values = append(values, object)
			}
		}
	case schema.Type.Is(openapi3.TypeArray):
		for _, item := range g.edges(schema.Items.Value) {
			items := g.items(schema, max(int(schema.MinItems), 2), whole)
			items[len(items)-1] = item
			values = append(values, items)
		}
	}
	return values
}

// alternatives are the values to try where schema describes one: each
// value at and just past the edge of each keyword the schema uses, and a
// value of each other JSON type.
func (g generator) alternatives(schema *openapi3.Schema) []any {
	values := []any{nil}
	otherTypes := map[string]any{
		openapi3.TypeString: "text", openapi3.TypeInteger: int64(7), openapi3.TypeNumber: 7.5, openapi3.TypeBoolean: true,
		openapi3.TypeArray: []any{}, openapi3.TypeObject: map[string]any{},
	}
	for _, typ := range slices.Sorted(maps.Keys(otherTypes)) {
		if !schema.Type.Is(typ) {
			values = append(values, otherTypes[typ])
		}
	}
	valid := g.sample(schema, whole)
	switch {
	case schema.Type.Is(openapi3.TypeString):
		text := valid.(string)
		values = append(values, "", " ", "a b", "A", "é", text+"\n", " "+text, strings.ToUpper(text), "not listed")
		for _, value := range schema.Enum {
			values = append(values, value)
		}
		if schema.MinLength > 0 {
			values = append(values, g.stretch(schema, text, int(schema.MinLength)), g.stretch(schema, text, int(schema.MinLength)-1))
		}
		if schema.MaxLength != nil {
			most := int(*schema.MaxLength)
			values = append(values, g.stretch(schema, text, most), g.stretch(schema, text, most+1), strings.Repeat("é", most), strings.Repeat("é", most+1))
		}
		if schema.Pattern != "" {
			// A pattern is held to as RE2 reads it, on the whole text.
			pattern := regexp.MustCompile(schema.Pattern)
			for _, probe := range []string{"0", "a", "Z", "_", "-", ".", "/", ":", "*", "a.b", "a/b", "a:b", "a-b_c.d", "1.2.3", "http://a", "https://a", "ftp://a", "com.example.Class", "com.example.*"} {
				values = append(values, probe)
				if pattern.MatchString(probe) {
					values = append(values, probe+" ", probe+"\n", "\n"+probe)
				}
			}
		}
		switch schema.Format {
		case "date-time":
			values = append(values, "2026-05-01T12:30:45.123456789+08:00", "2026-05-01T00:00:00-23:59", "2026-05-01", "yesterday",
				"2026-13-01T00:00:00Z", "2026-02-30T00:00:00Z", "2026-05-01T24:00:00Z", "2026-05-01 00:00:00Z", "2026-05-01T00:00:00", "0000-01-01T00:00:00Z", "9999-12-31T23:59:59Z")
		case "email":
			values = append(values, "a@b.test", "a@b", "a@", "@b.test", "no at sign", "a b@c.test", "A <a@b.test>", "a@b.test\n", "a@b@c.test", "é@b.test")
		case "uri":
			values = append(values, "http://a", "https://example.test:8443/hook?x=1#y", "/relative", "https://", "https://:443/hook", "https://user:password@example.test/hook",
				"https://@example.test/hook", "ftp://example.test/hook", "example.test/hook", "https://exa mple.test/", "HTTPS://EXAMPLE.TEST/")
		}
	case schema.Type.Is(openapi3.TypeInteger), schema.Type.Is(openapi3.TypeNumber):
		integer := schema.Type.Is(openapi3.TypeInteger)
		near := func(bound float64) {
			if integer {
				values = append(values, int64(bound)-1, int64(bound), int64(bound)+1)
			} else {
				values = append(values, bound-0.5, bound, bound+0.5)
			}
		}
		near(0)
		for _, bound := range []*float64{schema.Min, schema.Max, schema.ExclusiveMin.Value, schema.ExclusiveMax.Value} {
			if bound != nil {
				near(*bound)
			}
		}
		switch {
		case integer:
			values = append(values, int64(-1<<63), int64(1<<63-1), int64(1<<53+1), 0.5)
		case schema.Format == "double":
			values = append(values, -1.5e300, 1.5e300, 5e-324, int64(1<<53+1))
		default:
			// Without a format the number is read into a float32, which
			// the engine does not know: these are within one.
			values = append(values, -1.5e30, 1.5e30, 1e-45, int64(1<<24+1))
		}
	case schema.Type.Is(openapi3.TypeBoolean):
		values = append(values, true, false)
	case schema.Type.Is(openapi3.TypeArray):
		sizes := []int{0, 1, 2, int(schema.MinItems) - 1, int(schema.MinItems)}
		if schema.MaxItems != nil {
			sizes = append(sizes, int(*schema.MaxItems), int(*schema.MaxItems)+1)
		}
		slices.Sort(sizes)
		for _, size := range slices.Compact(sizes) {
			if size >= 0 {
				values = append(values, g.items(schema, size, whole))
			}
		}
		// The same item twice, and two that differ only in case.
		item := g.sample(schema.Items.Value, whole)
		values = append(values, []any{item, item})
		if text, isText := item.(string); isText {
			values = append(values, []any{text, strings.ToUpper(text)}, []any{text, text + "x", text})
		}
	case schema.Type.Is(openapi3.TypeObject) && len(schema.Properties) == 0:
		sizes := []int{0, 1, int(schema.MinProps) - 1, int(schema.MinProps)}
		if schema.MaxProps != nil {
			sizes = append(sizes, int(*schema.MaxProps), int(*schema.MaxProps)+1)
		}
		slices.Sort(sizes)
		for _, size := range slices.Compact(sizes) {
			if size >= 0 {
				object := map[string]any{}
				for i := range size {
					object["k"+strconv.Itoa(i)] = []any{float64(i), "text", map[string]any{"deep": nil}}
				}
				values = append(values, object)
			}
		}
	case schema.Type.Is(openapi3.TypeObject):
		// Each member left out, alone; a member the schema does not name;
		// only what is required; nothing.
		for _, name := range slices.Sorted(maps.Keys(schema.Properties)) {
			object := maps.Clone(valid.(map[string]any))
			delete(object, name)
			values = append(values, object)
		}
		unknown := maps.Clone(valid.(map[string]any))
		unknown["not named"] = map[string]any{"deep": []any{1.5, nil}}
		values = append(values, unknown, g.sample(schema, smallest), map[string]any{})
	}
	return values
}
