// Package plan compiles the contract into how each operation's request is
// read: its body once, from the bytes into the Go value its handler takes,
// held as it is read to everything the contract says of it, and at a cost
// the contract bounds.
package plan

import (
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strconv"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/ohmyrasp/control-plane/internal/control"
)

// Operation is who may call one operation and how its requests are read.
type Operation struct {
	// Name is the operation's operationId; Method and Pattern are the route
	// the contract serves it at.
	Name, Method, Pattern string
	Capability            Capability
	Parameters            []*Parameter
	// Body is nil when the operation declares none.
	Body *Body
}

// Capability is who may call an operation, as the contract declares it for
// each one, as x-capability: Public, Session, Agent, or a value of the
// contract's Capability enum, which a signed-in person must hold.
type Capability string

const (
	// Public operations take no credentials.
	Public Capability = "public"
	// Session operations serve any signed-in person.
	Session Capability = "session"
	// Agent operations serve agents and daemons, by their application's
	// credentials.
	Agent Capability = "agent"
)

// CapabilityExtension is the member of an operation object that declares
// its Capability.
const CapabilityExtension = "x-capability"

// Where a request carries a parameter (Parameter.In). A parameter carried
// anywhere else does not compile.
const (
	InPath   = "path"
	InQuery  = "query"
	InHeader = "header"
)

// Parameter is a path, query or header parameter an operation declares.
// The generated router binds it; the plan holds its values to its schema.
type Parameter struct {
	Name string
	// In is InPath, InQuery or InHeader.
	In       string
	Required bool
	// Takes is how many values a request may give it: 1, or the most
	// items of an array given as one value each. TooMany answers more.
	Takes   int
	TooMany string
	// Pointer is where its failures are reported: /<name>.
	Pointer string
	array   bool
	node    *node
}

// Limits bound a request body: its encoded bytes, the JSON values it holds
// (every scalar, object and array, at any depth, read or not) and how
// deeply they nest (the document's own members are at depth 1). The
// contract declares them for each body, as x-body-limits, and a body over
// any of them is refused before the rest of it is read.
type Limits struct {
	Bytes  int64 `json:"bytes"`
	Values int   `json:"values"`
	Depth  int   `json:"depth"`
}

// LimitsExtension is the member of a request body object that declares its
// Limits.
const LimitsExtension = "x-body-limits"

// Body is how one operation's request body is read: the node of its
// document, the Go type that binds, its limits and what reading it can
// cost.
type Body struct {
	Limits Limits
	root   *node
	typ    reflect.Type
	// structure is the most memory the largest value the schema's bounds
	// allow can take, and perValue the most one JSON value of the body
	// can, both beyond the text of its strings (Cost).
	structure, perValue int64
}

// Compile is the plan of the operation the contract declares at method and
// pattern, whose handler takes a body of the Go type body (nil without
// one). A request is held to everything its schemas say, as the console
// contract does, unless an agent makes it: the frozen agent contract is
// only read, its handlers answering what they always did. It fails when
// the operation does not declare its Capability, when the contract says
// something a request cannot be read by, when the Go type is not the one
// the schema describes, or when the body's limits do not hold the largest
// body its schema allows.
func Compile(doc *openapi3.T, method string, pattern string, body reflect.Type) (*Operation, error) {
	return compileOperation(doc, method, pattern, body, nil)
}

// compileOperation is Compile, holding a request to its whole schema when
// strict says so, and when strict is nil unless an agent makes it.
func compileOperation(doc *openapi3.T, method string, pattern string, body reflect.Type, strict *bool) (*Operation, error) {
	item := doc.Paths.Value(pattern)
	var declared *openapi3.Operation
	if item != nil {
		declared = item.GetOperation(method)
	}
	if declared == nil {
		return nil, fmt.Errorf("the contract declares no operation %s %s", method, pattern)
	}
	op := &Operation{Name: declared.OperationID, Method: method, Pattern: pattern}
	fail := func(format string, args ...any) (*Operation, error) {
		return nil, fmt.Errorf("%s: %s", op.Name, fmt.Sprintf(format, args...))
	}
	var err error
	if op.Capability, err = capability(doc, declared); err != nil {
		return fail("%v", err)
	}
	if strict == nil {
		holds := op.Capability != Agent
		strict = &holds
	}
	parameters := declared.Parameters
	for _, shared := range item.Parameters {
		if declared.Parameters.GetByInAndName(shared.Value.In, shared.Value.Name) == nil {
			parameters = append(parameters, shared)
		}
	}
	for _, ref := range parameters {
		parameter, err := compileParameter(ref.Value, *strict)
		if err != nil {
			return fail("%v", err)
		}
		op.Parameters = append(op.Parameters, parameter)
	}
	if (declared.RequestBody == nil) != (body == nil) {
		return fail("the contract declares a body: %v, the handler takes one: %v", declared.RequestBody != nil, body != nil)
	}
	if declared.RequestBody == nil {
		return op, nil
	}
	request := declared.RequestBody.Value
	media := request.Content.Get("application/json")
	if !request.Required || len(request.Content) != 1 || media == nil || media.Schema == nil {
		return fail("a request body must be required and JSON alone, with a schema")
	}
	root, err := compile(media.Schema.Value, body, *strict, op.Name)
	if err != nil {
		return nil, err
	}
	if root.kind != kindObject {
		return fail("a request body must be an object of the members its schema names")
	}
	op.Body = &Body{root: root, typ: body}
	encoded, err := json.Marshal(request.Extensions[LimitsExtension])
	if err == nil {
		err = json.Unmarshal(encoded, &op.Body.Limits)
	}
	limits := op.Body.Limits
	if err != nil || limits.Bytes < 2 || limits.Values < 1 || limits.Depth < 1 {
		return fail("its body must declare %s with bytes, values and depth (%v)", LimitsExtension, err)
	}
	if largest := root.largest(0); largest.Bytes > limits.Bytes || largest.Values > limits.Values || largest.Depth > limits.Depth {
		return fail("its schema allows a body of %d bytes, %d values and depth %d; its limits take %d, %d and %d",
			largest.Bytes, largest.Values, largest.Depth, limits.Bytes, limits.Values, limits.Depth)
	}
	op.Body.structure = allocated(int64(body.Size())) + root.structure(body, int64(limits.Values))
	op.Body.perValue = root.perValue(body)
	return op, nil
}

// capability is the Capability the operation declares.
func capability(doc *openapi3.T, declared *openapi3.Operation) (Capability, error) {
	value, _ := declared.Extensions[CapabilityExtension].(string)
	switch c := Capability(value); c {
	case "":
		return "", fmt.Errorf("it must declare %s: %s, %s, %s or a value of the Capability enum", CapabilityExtension, Public, Session, Agent)
	case Public, Session, Agent:
		return c, nil
	}
	if doc.Components != nil {
		if enum := doc.Components.Schemas["Capability"]; enum != nil && enum.Value != nil && slices.Contains(enum.Value.Enum, any(value)) {
			return Capability(value), nil
		}
	}
	return "", fmt.Errorf("its %s %q is none of %s, %s, %s or a value of the Capability enum", CapabilityExtension, value, Public, Session, Agent)
}

func compileParameter(parameter *openapi3.Parameter, strict bool) (*Parameter, error) {
	where := "the parameter " + parameter.Name
	p := &Parameter{Name: parameter.Name, In: parameter.In, Required: parameter.Required, Takes: 1, TooMany: "must be given once", Pointer: Pointer(parameter.Name)}
	if p.In != InPath && p.In != InQuery && p.In != InHeader {
		return nil, fmt.Errorf("%s: a request carries a parameter in its path, its query or a header, not in its %s", where, p.In)
	}
	schema := parameter.Schema.Value
	if schema.Type.Is(openapi3.TypeArray) {
		exploded := parameter.Explode == nil || *parameter.Explode
		if p.In != InQuery || !exploded || schema.MaxItems == nil || schema.Items == nil {
			return nil, fmt.Errorf("%s: an array must be a query parameter given as one value for each item, at most maxItems of them", where)
		}
		p.array, p.Takes, p.TooMany = true, int(*schema.MaxItems), "must have at most "+count(int(*schema.MaxItems), "item")
		if err := onlyKeywords(schema, []string{"type", "items", "maxItems"}); err != nil {
			return nil, fmt.Errorf("%s: %v", where, err)
		}
		schema = schema.Items.Value
	}
	var err error
	if p.node, err = compile(schema, nil, strict, where); err != nil {
		return nil, err
	}
	if p.node.kind > kindBoolean {
		return nil, fmt.Errorf("%s: a parameter must be a string, a number or a boolean, or an array of them", where)
	}
	return p, nil
}

// Check holds the values a request gives the parameter, none when it gives
// it none, to its schema, as text: the generated router binds an integer
// with strconv.ParseInt and a boolean with strconv.ParseBool, so those say
// what one is. Each failure is added to report, at /<name>, or at
// /<name>/<index> for an item of an array.
func (p *Parameter) Check(values []string, report *Report) {
	if len(values) == 0 && p.Required {
		report.Add(p.Pointer, control.FieldRequired, "is required")
	}
	for i, value := range values {
		pointer := p.Pointer
		if p.array {
			pointer += "/" + strconv.Itoa(i)
		}
		if !control.StorableText(value) {
			report.Add(pointer, control.FieldInvalidFormat, unstorableMessage)
		} else if code, message := p.node.checkText(value); code != "" {
			report.Add(pointer, code, message)
		}
	}
}

// checkText holds a parameter's value, given as text, to the node.
func (n *node) checkText(text string) (code string, message string) {
	switch n.kind {
	case kindInteger:
		integer, err := strconv.ParseInt(text, 10, 64)
		if err != nil {
			return control.FieldInvalidType, n.wrongType
		}
		return n.integerOutside(integer)
	case kindNumber:
		number, err := strconv.ParseFloat(text, n.bits)
		if err != nil {
			return control.FieldInvalidType, n.wrongType
		}
		return n.numberOutside(number)
	case kindBoolean:
		if _, err := strconv.ParseBool(text); err != nil {
			return control.FieldInvalidType, n.wrongType
		}
		return "", ""
	}
	return n.bindText([]byte(text), reflect.Value{})
}

// largest is the largest body the node's schema allows by its own bounds,
// at depth, as the encoder that writes it longest writes it
// (encoding/json, which writes <, > and & as six bytes): every string at
// its maxLength, every array at its maxItems, every member present. A
// string, array or object of unnamed members the schema leaves unbounded
// counts at its least; the body's declared limits bound those alone.
func (n *node) largest(depth int) Limits {
	bound := Limits{Bytes: 2, Values: 1, Depth: depth}
	switch n.kind {
	case kindString:
		for value := range n.enum {
			bound.Bytes = max(bound.Bytes, int64(len(value))+2)
		}
		if n.enum == nil && n.maxLength >= 0 {
			bound.Bytes += 6 * int64(n.maxLength)
		}
	case kindInteger:
		bound.Bytes = int64(len("-9223372036854775808"))
	case kindNumber:
		bound.Bytes = int64(len("-1.7976931348623157e+308"))
	case kindBoolean:
		bound.Bytes = int64(len("false"))
	case kindArray:
		if n.max >= 0 {
			item := n.items.largest(depth + 1)
			bound.Bytes += int64(n.max) * (item.Bytes + 1)
			bound.Values += n.max * item.Values
			bound.Depth = max(bound.Depth, item.Depth)
		}
	case kindObject:
		for name, member := range n.members {
			value := member.node.largest(depth + 1)
			bound.Bytes += int64(len(name)) + 4 + value.Bytes
			bound.Values += value.Values
			bound.Depth = max(bound.Depth, value.Depth)
		}
	}
	return bound
}
