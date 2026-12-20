package plan

import (
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/getkin/kin-openapi/openapi3"
	openapi_types "github.com/oapi-codegen/runtime/types"
	"github.com/ohmyrasp/control-plane/internal/control"
)

// kind is the JSON type a node reads.
type kind uint8

const (
	kindString kind = iota + 1
	kindInteger
	kindNumber
	kindBoolean
	kindArray
	// kindObject is an object of the members its schema names, read into a
	// struct.
	kindObject
	// kindFree is an object of members its schema does not name, each any
	// JSON value, read into a map[string]any.
	kindFree
)

// node is how one value of a request is read: the JSON type it must have,
// the Go type it is read into and what its schema holds it to, each failure
// with the code and words that answer it. The schema's allOf parts are one
// node. A node compiled for the frozen agent contract (Compile) keeps only
// what reading the value needs: its type, its members and items, and the
// sizes that bound what it costs.
type node struct {
	kind kind
	// nullable takes null for no value, as the frozen agent contract does;
	// a console request may not say null.
	nullable  bool
	wrongType string

	// A string: its length in characters, the format that binds it, its
	// pattern and the values it may take.
	minLength, maxLength int
	format               *format
	pattern              *regexp.Regexp
	enum                 map[string]struct{}
	notListed            string

	// A number: its bounds, the size of float it is read into, and what
	// answers one its Go type cannot hold.
	low, high *bound
	bits      int
	beyond    string

	// An array, or the members of an object, at most max and at least min
	// of them (max -1 for no bound), and what answers one outside them.
	items             *node
	unique            bool
	min, max          int
	tooShort, tooLong string

	// An object the schema names the members of.
	members  map[string]*member
	required []*member
	// closed refuses a member the schema does not name; otherwise it is
	// read past.
	closed bool
}

// member is a member a schema names, read into a field of its object's
// struct.
type member struct {
	name string
	// token is the member's JSON pointer token, led by its slash.
	token []byte
	field int
	// bit marks the member in the set of those an object has given.
	bit  uint64
	node *node
}

// bound is the least or the most a number may be.
type bound struct {
	value     float64
	integer   int64
	exclusive bool
	message   string
}

// format is a string format the contract names: how its text is checked
// and bound, as the Go type its member is read into reads it, so the edge
// accepts exactly the values the handler can hold.
type format struct {
	message string
	// typ is the Go type the format binds, nil for a string.
	typ reflect.Type
	// bind reports whether text is in the format and, given a destination,
	// binds it there.
	bind func(text []byte, dst reflect.Value) bool
	// parsed marks a format a library parses, which allocates as it does
	// (Body.Cost).
	parsed bool
}

const (
	unstorableMessage = "must be UTF-8 text without NUL characters"
	notNullMessage    = "must not be null"
	patternMessage    = "is not in the expected format"
)

var (
	int64Message  = fmt.Sprintf("must be between %d and %d", math.MinInt64, math.MaxInt64)
	doubleMessage = fmt.Sprintf("must be between %g and %g", -math.MaxFloat64, math.MaxFloat64)
	floatMessage  = fmt.Sprintf("must be between %g and %g", -math.MaxFloat32, math.MaxFloat32)
)

var formats = map[string]*format{
	"date-time": {message: "must be an RFC 3339 date-time", typ: reflect.TypeFor[time.Time](), bind: func(text []byte, dst reflect.Value) bool {
		var parsed time.Time
		if parsed.UnmarshalText(text) != nil {
			return false
		}
		if dst.IsValid() {
			*dst.Addr().Interface().(*time.Time) = parsed
		}
		return true
	}},
	"email": {message: "must be an email address", typ: reflect.TypeFor[openapi_types.Email](), parsed: true, bind: func(text []byte, dst reflect.Value) bool {
		quoted, err := json.Marshal(string(text))
		var parsed openapi_types.Email
		if err != nil || parsed.UnmarshalJSON(quoted) != nil {
			return false
		}
		if dst.IsValid() {
			dst.SetString(string(parsed))
		}
		return true
	}},
	// The contract names only http(s) URLs uri: each also carries the
	// pattern ^https?://.
	"uri": {message: "must be an http or https URL with a host and no user name or password", parsed: true, bind: func(text []byte, dst reflect.Value) bool {
		kept := string(text)
		if control.ValidateHTTPURL(kept) != nil {
			return false
		}
		if dst.IsValid() {
			dst.SetString(kept)
		}
		return true
	}},
}

// ignoredKeywords say nothing a request is read or checked by.
var ignoredKeywords = []string{"description", "title", "example", "examples", "default", "deprecated"}

// keywords are the schema keywords each kind of node reads. A request
// schema that uses any other does not compile, so none is ever read as if
// it did not.
var keywords = map[kind][]string{
	kindString:  {"type", "minLength", "maxLength", "pattern", "format", "enum"},
	kindInteger: {"type", "minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum", "format"},
	kindNumber:  {"type", "minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum", "format"},
	kindBoolean: {"type"},
	kindArray:   {"type", "items", "minItems", "maxItems", "uniqueItems"},
	kindObject:  {"type", "properties", "required", "minProperties", "additionalProperties"},
	kindFree:    {"type", "additionalProperties", "minProperties", "maxProperties"},
}

// compile is the node that reads a value of schema into typ; typ is nil
// for a parameter, which the generated router binds. strict holds the value
// to everything its schema says; otherwise the node only reads it.
func compile(schema *openapi3.Schema, typ reflect.Type, strict bool, where string) (*node, error) {
	fail := func(format string, args ...any) (*node, error) {
		return nil, fmt.Errorf("%s: %s", where, fmt.Sprintf(format, args...))
	}
	schema, err := flatten(schema)
	if err != nil {
		return fail("%v", err)
	}
	n := &node{nullable: !strict, minLength: 0, maxLength: -1, max: -1}
	switch {
	case schema.Type.Is(openapi3.TypeString):
		n.kind, n.wrongType = kindString, "must be a string"
	case schema.Type.Is(openapi3.TypeInteger):
		n.kind, n.wrongType = kindInteger, "must be an integer"
	case schema.Type.Is(openapi3.TypeNumber):
		n.kind, n.wrongType = kindNumber, "must be a number"
	case schema.Type.Is(openapi3.TypeBoolean):
		n.kind, n.wrongType = kindBoolean, "must be true or false"
	case schema.Type.Is(openapi3.TypeArray):
		n.kind, n.wrongType = kindArray, "must be an array"
	case schema.Type.Is(openapi3.TypeObject) && len(schema.Properties) == 0 && schema.AdditionalProperties.Has != nil && *schema.AdditionalProperties.Has:
		n.kind, n.wrongType = kindFree, "must be an object"
	case schema.Type.Is(openapi3.TypeObject):
		n.kind, n.wrongType = kindObject, "must be an object"
	default:
		return fail("a request value must have one type, this has %v", schema.Type)
	}
	if err := onlyKeywords(schema, keywords[n.kind]); err != nil {
		return fail("%v", err)
	}

	switch n.kind {
	case kindString:
		if schema.Format != "" {
			if n.format = formats[schema.Format]; n.format == nil {
				return fail("the string format %q is not one a request is read by", schema.Format)
			}
		}
		bound := reflect.TypeFor[string]()
		if n.format != nil && n.format.typ != nil {
			bound = n.format.typ
		}
		if typ != nil && (typ.Kind() != bound.Kind() || bound.Kind() == reflect.Struct && typ != bound) {
			return fail("a string of format %q is read into a %s, not the %s the generated type has", schema.Format, bound, typ)
		}
		if !strict {
			if n.format != nil && n.format.typ == nil {
				n.format = nil
			}
			break
		}
		n.minLength = int(schema.MinLength)
		n.tooShort = "must be at least " + count(n.minLength, "character")
		if schema.MaxLength != nil {
			n.maxLength = int(*schema.MaxLength)
			n.tooLong = "must be at most " + count(n.maxLength, "character")
		}
		if schema.Pattern != "" {
			if n.pattern, err = regexp.Compile(schema.Pattern); err != nil {
				return fail("the pattern %q does not compile: %v", schema.Pattern, err)
			}
		}
		if (n.pattern != nil || n.format != nil && n.format.parsed) && n.maxLength < 0 {
			return fail("a string held to a pattern, or to a format that is parsed, must bound its length: checking it costs memory in proportion to it")
		}
		if len(schema.Enum) > 0 {
			n.enum = map[string]struct{}{}
			listed := make([]string, 0, len(schema.Enum))
			for _, value := range schema.Enum {
				text, isText := value.(string)
				if !isText {
					return fail("an enum lists %v, which is not a string", value)
				}
				n.enum[text] = struct{}{}
				quoted, _ := json.Marshal(text)
				listed = append(listed, string(quoted))
			}
			n.notListed = "must be one of " + strings.Join(listed, ", ")
		}

	case kindInteger, kindNumber:
		integer := n.kind == kindInteger
		want := map[string]reflect.Kind{"": reflect.Float32, "double": reflect.Float64}
		if integer {
			want = map[string]reflect.Kind{"": reflect.Int, "int64": reflect.Int64}
		}
		bound, known := want[schema.Format]
		if !known || typ != nil && typ.Kind() != bound {
			return fail("a number of format %q is not read into the %v the generated type has", schema.Format, typ)
		}
		switch n.bits, n.beyond = 64, doubleMessage; {
		case integer:
			n.beyond = int64Message
		case bound == reflect.Float32:
			n.bits, n.beyond = 32, floatMessage
		}
		if !strict {
			break
		}
		exclusiveLow, exclusiveHigh := schema.ExclusiveMin, schema.ExclusiveMax
		if n.low, err = newBound(schema.Min, exclusiveLow, "must be at least ", "must be greater than ", integer); err != nil {
			return fail("%v", err)
		}
		if n.high, err = newBound(schema.Max, exclusiveHigh, "must be at most ", "must be less than ", integer); err != nil {
			return fail("%v", err)
		}

	case kindBoolean:
		if typ != nil && typ.Kind() != reflect.Bool {
			return fail("a boolean is not read into a %s", typ)
		}

	case kindArray:
		if schema.Items == nil || schema.Items.Value == nil {
			return fail("an array must say what its items are")
		}
		var item reflect.Type
		if typ != nil {
			if typ.Kind() != reflect.Slice {
				return fail("an array is not read into a %s", typ)
			}
			item = typ.Elem()
		}
		if n.items, err = compile(schema.Items.Value, item, strict, where+"[]"); err != nil {
			return nil, err
		}
		if schema.MaxItems != nil {
			n.max = int(*schema.MaxItems)
			n.tooLong = "must have at most " + count(n.max, "item")
		}
		if !strict {
			break
		}
		n.min = int(schema.MinItems)
		n.tooShort = "must have at least " + count(n.min, "item")
		if n.unique = schema.UniqueItems; n.unique && (n.items.kind != kindString || n.items.format != nil || n.max < 0 || n.max > maxUniqueItems) {
			return fail("only an array of at most %d plain strings can be held to distinct items", maxUniqueItems)
		}

	case kindFree:
		if typ != reflect.TypeFor[map[string]any]() {
			return fail("an object of members its schema does not name is read into a map[string]any, not a %v", typ)
		}
		if schema.MaxProps != nil {
			n.max = int(*schema.MaxProps)
			n.tooLong = "must have at most " + count(n.max, "member")
		}
		if strict {
			n.min = int(schema.MinProps)
			n.tooShort = "must have at least " + count(n.min, "member")
		}

	case kindObject:
		if additional := schema.AdditionalProperties; additional.Schema != nil || additional.Has != nil && *additional.Has {
			return fail("an object that names members cannot also take members it does not name")
		} else if additional.Has != nil {
			n.closed = strict
		}
		if typ == nil || typ.Kind() != reflect.Struct {
			return fail("an object is not read into a %v", typ)
		}
		fields := map[string]int{}
		for i := range typ.NumField() {
			name, _, _ := strings.Cut(typ.Field(i).Tag.Get("json"), ",")
			fields[name] = i
		}
		if len(schema.Properties) > 64 || len(fields) != len(schema.Properties) {
			return fail("the schema names %d members, at most 64 are read, and %s has %d fields", len(schema.Properties), typ, len(fields))
		}
		n.members = map[string]*member{}
		for i, name := range slices.Sorted(maps.Keys(schema.Properties)) {
			field, found := fields[name]
			if !found {
				return fail("%s has no field for the member %s", typ, name)
			}
			into := typ.Field(field).Type
			if into.Kind() == reflect.Pointer {
				into = into.Elem()
			}
			read, err := compile(schema.Properties[name].Value, into, strict, where+"."+name)
			if err != nil {
				return nil, err
			}
			n.members[name] = &member{name: name, token: []byte(Pointer(name)), field: field, bit: 1 << i, node: read}
		}
		if !strict {
			break
		}
		for _, name := range schema.Required {
			required := n.members[name]
			if required == nil {
				return fail("the member %s is required and not described", name)
			}
			n.required = append(n.required, required)
		}
		n.min = int(schema.MinProps)
		n.tooShort = "must have at least " + count(n.min, "member")
	}
	return n, nil
}

// maxUniqueItems bounds an array held to distinct items: each item is
// compared with those before it.
const maxUniqueItems = 1024

// flatten is schema with its allOf parts made part of it: an object's
// members and the members it requires are those of every part.
func flatten(schema *openapi3.Schema) (*openapi3.Schema, error) {
	if len(schema.AllOf) == 0 {
		return schema, nil
	}
	flat := *schema
	flat.AllOf, flat.Properties, flat.Required = nil, openapi3.Schemas{}, slices.Clone(schema.Required)
	maps.Copy(flat.Properties, schema.Properties)
	for _, ref := range schema.AllOf {
		part, err := flatten(ref.Value)
		if err != nil {
			return nil, err
		}
		if err := onlyKeywords(part, []string{"type", "properties", "required"}); err != nil || !part.Type.Is(openapi3.TypeObject) {
			return nil, fmt.Errorf("a part of an allOf must be an object of members and those it requires (%v)", err)
		}
		for name, property := range part.Properties {
			if _, twice := flat.Properties[name]; twice {
				return nil, fmt.Errorf("two parts of an allOf describe the member %s", name)
			}
			flat.Properties[name] = property
		}
		flat.Required = append(flat.Required, part.Required...)
		flat.Type = part.Type
	}
	return &flat, nil
}

// onlyKeywords fails when schema uses a keyword that is neither one of
// read nor one that says nothing a request is read by.
func onlyKeywords(schema *openapi3.Schema, read []string) error {
	encoded, err := json.Marshal(schema)
	if err != nil {
		return err
	}
	var used map[string]json.RawMessage
	if err := json.Unmarshal(encoded, &used); err != nil {
		return err
	}
	for _, keyword := range slices.Sorted(maps.Keys(used)) {
		if !slices.Contains(read, keyword) && !slices.Contains(ignoredKeywords, keyword) && !strings.HasPrefix(keyword, "x-") {
			return fmt.Errorf("the keyword %s is not one a request is read by", keyword)
		}
	}
	return nil
}

// newBound is the bound a minimum or maximum sets, inclusive or, by its
// exclusive keyword (a value of its own in OpenAPI 3.1, a flag beside the
// inclusive one in 3.0), exclusive; nil when the schema sets none.
func newBound(inclusive *float64, exclusive openapi3.ExclusiveBound, atLeast string, beyond string, integer bool) (*bound, error) {
	var b *bound
	switch {
	case exclusive.Value != nil:
		b = &bound{value: *exclusive.Value, exclusive: true}
	case inclusive != nil:
		b = &bound{value: *inclusive, exclusive: exclusive.Bool != nil && *exclusive.Bool}
	default:
		return nil, nil
	}
	b.integer = int64(b.value)
	if integer && float64(b.integer) != b.value {
		return nil, fmt.Errorf("the bound %v of an integer is not one", b.value)
	}
	words := atLeast
	if b.exclusive {
		words = beyond
	}
	b.message = words + strconv.FormatFloat(b.value, 'f', -1, 64)
	return b, nil
}

func count(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return strconv.Itoa(n) + " " + noun + "s"
}

// bindText checks text against a string node, the most basic failure
// first (its length, its format, its pattern, then the values it may
// take), and, given a destination, binds it there. It returns the code and
// words of the failure, "" for none.
func (n *node) bindText(text []byte, dst reflect.Value) (code string, message string) {
	if n.maxLength >= 0 || n.minLength > 0 {
		switch length := utf8.RuneCount(text); {
		case n.maxLength >= 0 && length > n.maxLength:
			return control.FieldTooLong, n.tooLong
		case length < n.minLength:
			return control.FieldTooShort, n.tooShort
		}
	}
	if n.format != nil && !n.format.bind(text, dst) {
		return control.FieldInvalidFormat, n.format.message
	}
	if n.pattern != nil && !n.pattern.Match(text) {
		return control.FieldInvalidFormat, patternMessage
	}
	if n.enum != nil {
		if _, listed := n.enum[string(text)]; !listed {
			return control.FieldInvalid, n.notListed
		}
	}
	if n.format == nil && dst.IsValid() {
		dst.SetString(string(text))
	}
	return "", ""
}

func (n *node) integerOutside(value int64) (code string, message string) {
	switch {
	case n.low != nil && (value < n.low.integer || n.low.exclusive && value == n.low.integer):
		return control.FieldOutOfRange, n.low.message
	case n.high != nil && (value > n.high.integer || n.high.exclusive && value == n.high.integer):
		return control.FieldOutOfRange, n.high.message
	}
	return "", ""
}

func (n *node) numberOutside(value float64) (code string, message string) {
	switch {
	case n.low != nil && (value < n.low.value || n.low.exclusive && value == n.low.value):
		return control.FieldOutOfRange, n.low.message
	case n.high != nil && (value > n.high.value || n.high.exclusive && value == n.high.value):
		return control.FieldOutOfRange, n.high.message
	}
	return "", ""
}
