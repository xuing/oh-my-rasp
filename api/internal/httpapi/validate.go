package httpapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/getkin/kin-openapi/openapi3filter"
	"github.com/go-chi/chi/v5"
	openapi_types "github.com/oapi-codegen/runtime/types"
	"github.com/ohmyrasp/control-plane/internal/control"
)

// contractFormats checks each format the contract names the way the
// generated binder parses it, so the edge accepts exactly the values the
// handler can bind.
var contractFormats = []openapi3.SchemaValidationOption{
	openapi3.WithStringFormatValidator("date-time", openapi3.NewCallbackValidator(func(value string) error {
		_, err := time.Parse(time.RFC3339, value)
		return err
	})),
	openapi3.WithStringFormatValidator("email", openapi3.NewCallbackValidator(func(value string) error {
		quoted, err := json.Marshal(value)
		if err != nil {
			return err
		}
		return new(openapi_types.Email).UnmarshalJSON(quoted)
	})),
	// The contract names only http(s) URLs uri (TestEveryURIIsAnHTTPURL).
	openapi3.WithStringFormatValidator("uri", openapi3.NewCallbackValidator(control.ValidateHTTPURL)),
}

// validateRequest checks a canonical console request against the contract
// of its operation, every declared parameter and then the body, and adds
// every member that breaks it to report. The contract is checked
// with the schema engine OpenAPI 3.0 documents use: no request schema uses a
// keyword only JSON Schema 2020-12 knows (TestRequestSchemasNeedNoJSONSchema2020),
// and this engine reports each missing member at its own pointer. An error
// that is not a verdict on the request, such as a pattern the engine cannot
// compile, is returned as it is, a server fault.
func validateRequest(r *http.Request, contract routeContract, query url.Values, report *fieldReport) error {
	report.nextCheck()
	input := &openapi3filter.RequestValidationInput{
		Request:     r,
		PathParams:  pathParameters(r),
		QueryParams: query,
		Options: &openapi3filter.Options{
			MultiError:              true,
			SkipSettingDefaults:     true,
			SchemaValidationOptions: contractFormats,
		},
	}
	for _, parameter := range contract.parameters {
		err := openapi3filter.ValidateParameter(r.Context(), input, parameter.Value)
		if err == nil {
			continue
		}
		if err := describeParameterViolation(parameter.Value, err, report); err != nil {
			return err
		}
	}
	if body, ok := r.Body.(*document); ok {
		options := append([]openapi3.SchemaValidationOption{openapi3.VisitAsRequest(), openapi3.MultiErrors()}, contractFormats...)
		if err := contract.body.VisitJSON(body.value, options...); err != nil {
			return describeSchemaViolations(err, "", report)
		}
	}
	return nil
}

func pathParameters(r *http.Request) map[string]string {
	route := chi.RouteContext(r.Context())
	if route == nil {
		return nil
	}
	parameters := make(map[string]string, len(route.URLParams.Keys))
	for i, key := range route.URLParams.Keys {
		parameters[key] = route.URLParams.Values[i]
	}
	return parameters
}

// describeParameterViolation reports why parameter breaks the contract, at
// /<name>, in the words the binder's own errors use.
func describeParameterViolation(parameter *openapi3.Parameter, err error, report *fieldReport) error {
	var refused *openapi3filter.RequestError
	if !errors.As(err, &refused) {
		return err
	}
	pointer := parameterPointer(parameter.Name)
	var malformed *openapi3filter.ParseError
	switch {
	case errors.Is(refused.Err, openapi3filter.ErrInvalidRequired):
		report.add(pointer, control.FieldRequired, "is required")
		return nil
	case errors.Is(refused.Err, openapi3filter.ErrInvalidEmptyValue), errors.As(refused.Err, &malformed):
		report.add(pointer, control.FieldInvalidType, "must be "+typeName(parameter.Schema.Value))
		return nil
	}
	return describeSchemaViolations(refused.Err, pointer, report)
}

// describeSchemaViolations adds to report every member err, a schema
// engine's verdict, says breaks the contract, each pointer under base. The
// causes of a failed allOf are its own violations.
func describeSchemaViolations(err error, base string, report *fieldReport) error {
	switch violation := err.(type) {
	case openapi3.MultiError:
		for _, each := range violation {
			if err := describeSchemaViolations(each, base, report); err != nil {
				return err
			}
		}
		return nil
	case *openapi3.SchemaError:
		var causes openapi3.MultiError
		if violation.Origin != nil && errors.As(violation.Origin, &causes) {
			return describeSchemaViolations(causes, base, report)
		}
		for _, field := range describeSchemaViolation(violation, base, report) {
			report.add(field.Path, field.Code, field.Message)
		}
		return nil
	}
	return err
}

// describeSchemaViolation maps one failed keyword to its field code: a
// missing member is required; a value of the wrong type, null included, is
// invalid_type; a length or count over or under its bound is too_long or
// too_short; a number outside its bounds is out_of_range; a pattern or
// format it does not match is invalid_format; a member the schema does not
// allow is not_allowed; any other keyword, enum among them, is invalid.
//
// A pointer is rendered only when report has room to list it: a body within
// its budget can hold many failing members under one long name.
func describeSchemaViolation(violation *openapi3.SchemaError, base string, report *fieldReport) []control.FieldError {
	tokens := violation.JSONPointer()
	member := func(name ...string) (string, bool) {
		path := slices.Concat(tokens, name)
		length := len(base)
		for _, token := range path {
			length += 1 + len(token) + strings.Count(token, "~") + strings.Count(token, "/")
		}
		if !report.room(length) {
			return "", false
		}
		pointer := base
		for _, token := range path {
			pointer += "/" + jsonPointerEscaper.Replace(token)
		}
		return pointer, true
	}
	schema := violation.Schema
	refuse := func(code string, format string, args ...any) []control.FieldError {
		pointer, listed := member()
		if !listed {
			return nil
		}
		return []control.FieldError{{Path: pointer, Code: code, Message: fmt.Sprintf(format, args...)}}
	}
	switch violation.SchemaField {
	case "required":
		return refuse(control.FieldRequired, "is required")
	case "properties":
		// A member additionalProperties: false refuses: the engine reports
		// it at the object, so each member the schema does not name is.
		object, _ := violation.Value.(map[string]any)
		var fields []control.FieldError
		for name := range object {
			if _, named := schema.Properties[name]; !named {
				if pointer, listed := member(name); listed {
					fields = append(fields, control.FieldError{Path: pointer, Code: control.FieldNotAllowed, Message: "is not allowed"})
				}
			}
		}
		return fields
	}
	if violation.Value == nil {
		return refuse(control.FieldInvalidType, "must not be null")
	}
	switch violation.SchemaField {
	case "type", "nullable":
		return refuse(control.FieldInvalidType, "must be %s", typeName(schema))
	case "minLength":
		return refuse(control.FieldTooShort, "must be at least %s", count(schema.MinLength, "character"))
	case "maxLength":
		return refuse(control.FieldTooLong, "must be at most %s", count(*schema.MaxLength, "character"))
	case "minItems":
		return refuse(control.FieldTooShort, "must have at least %s", count(schema.MinItems, "item"))
	case "maxItems":
		return refuse(control.FieldTooLong, "must have at most %s", count(*schema.MaxItems, "item"))
	case "minProperties":
		return refuse(control.FieldTooShort, "must have at least %s", count(schema.MinProps, "member"))
	case "maxProperties":
		return refuse(control.FieldTooLong, "must have at most %s", count(*schema.MaxProps, "member"))
	case "minimum":
		return refuse(control.FieldOutOfRange, "must be at least %s", number(*schema.Min))
	case "maximum":
		return refuse(control.FieldOutOfRange, "must be at most %s", number(*schema.Max))
	case "exclusiveMinimum":
		return refuse(control.FieldOutOfRange, "must be greater than %s", number(exclusiveBound(schema.ExclusiveMin, schema.Min)))
	case "exclusiveMaximum":
		return refuse(control.FieldOutOfRange, "must be less than %s", number(exclusiveBound(schema.ExclusiveMax, schema.Max)))
	case "pattern":
		return refuse(control.FieldInvalidFormat, "is not in the expected format")
	case "format":
		return refuse(describeFormat(schema.Format, violation.Value))
	case "enum":
		// The engine checks an enum before the type; a value of another
		// JSON type is answered as one, as it is where there is no enum.
		if !holdsType(schema, violation.Value) {
			return refuse(control.FieldInvalidType, "must be %s", typeName(schema))
		}
		allowed := make([]string, 0, len(schema.Enum))
		for _, value := range schema.Enum {
			encoded, _ := json.Marshal(value)
			allowed = append(allowed, string(encoded))
		}
		return refuse(control.FieldInvalid, "must be one of %s", strings.Join(allowed, ", "))
	case "uniqueItems":
		return refuse(control.FieldInvalid, "must not repeat an item")
	case "multipleOf":
		return refuse(control.FieldInvalid, "must be a multiple of %s", number(*schema.MultipleOf))
	}
	return refuse(control.FieldInvalid, "is invalid")
}

func describeFormat(format string, value any) (string, string) {
	if _, text := value.(string); !text {
		// The numeric formats bound a number's size.
		return control.FieldOutOfRange, "is out of range"
	}
	switch format {
	case "date-time":
		return control.FieldInvalidFormat, "must be an RFC 3339 date-time"
	case "email":
		return control.FieldInvalidFormat, "must be an email address"
	case "uri":
		return control.FieldInvalidFormat, "must be an http or https URL with a host and no user name or password"
	}
	return control.FieldInvalidFormat, "is not in the expected format"
}

// holdsType reports whether value is of a JSON type schema allows: an
// integer is also a number.
func holdsType(schema *openapi3.Schema, value any) bool {
	typ := jsonType(value)
	return schema.Type.Permits(typ) || typ == openapi3.TypeInteger && schema.Type.Permits(openapi3.TypeNumber)
}

// jsonType is the schema type of a document value.
func jsonType(value any) string {
	switch value := value.(type) {
	case string:
		return openapi3.TypeString
	case bool:
		return openapi3.TypeBoolean
	case json.Number:
		if _, err := value.Int64(); err == nil {
			return openapi3.TypeInteger
		}
		return openapi3.TypeNumber
	case []any:
		return openapi3.TypeArray
	case map[string]any:
		return openapi3.TypeObject
	}
	return openapi3.TypeNull
}

// typeName names the JSON type a schema asks for, as the binder's errors do.
func typeName(schema *openapi3.Schema) string {
	types := schema.Type.Slice()
	if i := slices.Index(types, openapi3.TypeNull); i >= 0 {
		types = slices.Delete(slices.Clone(types), i, i+1)
	}
	if len(types) != 1 {
		return "of another type"
	}
	return map[string]string{
		openapi3.TypeString:  "a string",
		openapi3.TypeInteger: "an integer",
		openapi3.TypeNumber:  "a number",
		openapi3.TypeBoolean: "true or false",
		openapi3.TypeArray:   "an array",
		openapi3.TypeObject:  "an object",
	}[types[0]]
}

func count(n uint64, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return strconv.FormatUint(n, 10) + " " + noun + "s"
}

func number(value float64) string {
	return strconv.FormatFloat(value, 'f', -1, 64)
}

// exclusiveBound is the bound an exclusiveMinimum or exclusiveMaximum sets:
// its own value (OpenAPI 3.1) or, as a flag, the inclusive one (3.0).
func exclusiveBound(exclusive openapi3.ExclusiveBound, inclusive *float64) float64 {
	if exclusive.Value != nil {
		return *exclusive.Value
	}
	return *inclusive
}
