package plan

import (
	"context"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/ohmyrasp/control-plane/internal/generated"
)

// contract is the contract the server serves.
func contract(t testing.TB) *openapi3.T {
	t.Helper()
	doc, err := generated.GetSpec()
	if err == nil {
		err = doc.Validate(context.Background())
	}
	if err != nil {
		t.Fatalf("the contract does not load: %v", err)
	}
	return doc
}

// route is one operation of the contract and the Go type its handler takes
// as its body, nil without one.
type route struct {
	name, method, pattern string
	body                  reflect.Type
	// agent marks an operation of the frozen agent contract, which an
	// agent calls with its application's credentials in headers.
	agent bool
}

func routes(t testing.TB, doc *openapi3.T) []route {
	t.Helper()
	var all []route
	for pattern, item := range doc.Paths.Map() {
		for method, op := range item.Operations() {
			name := strings.ToUpper(op.OperationID[:1]) + op.OperationID[1:]
			handler, found := reflect.TypeFor[generated.StrictServerInterface]().MethodByName(name)
			if !found {
				t.Fatalf("the generated server has no operation %s", name)
			}
			r := route{name: name, method: method, pattern: pattern, agent: op.Parameters.GetByInAndName(openapi3.ParameterInHeader, "X-OhMyRasp-App-ID") != nil}
			if body, found := handler.Type.In(1).FieldByName("Body"); found {
				r.body = body.Type.Elem()
			}
			all = append(all, r)
		}
	}
	slices.SortFunc(all, func(a, b route) int { return strings.Compare(a.name, b.name) })
	return all
}

// compiled is the plan of every operation with a body, by name.
func compiled(t testing.TB) map[string]*Operation {
	t.Helper()
	doc := contract(t)
	plans := map[string]*Operation{}
	for _, r := range routes(t, doc) {
		op, err := Compile(doc, r.method, r.pattern, r.body)
		if err != nil {
			t.Fatalf("%s: %v", r.name, err)
		}
		if op.Body != nil {
			plans[r.name] = op
		}
	}
	return plans
}

func TestEveryOperationOfTheContractCompiles(t *testing.T) {
	doc := contract(t)
	bodies := 0
	for _, r := range routes(t, doc) {
		for _, strict := range []bool{true, false} {
			op, err := compileOperation(doc, r.method, r.pattern, r.body, &strict)
			if err != nil {
				t.Errorf("%s (strict %v): %v", r.name, strict, err)
				continue
			}
			if (op.Capability == Agent) != r.agent {
				t.Errorf("%s: its capability is %q, and it takes an application's credentials: %v", r.name, op.Capability, r.agent)
			}
			if strict == r.agent || op.Body == nil {
				continue
			}
			bodies++
			largest := op.Body.root.largest(0)
			t.Logf("%-28s limits %8d bytes %6d values depth %2d; schema's largest %7d/%5d/%d; type %5d bytes; structure %10d, a value %5d; cost %10d",
				r.name, op.Body.Limits.Bytes, op.Body.Limits.Values, op.Body.Limits.Depth, largest.Bytes, largest.Values, largest.Depth,
				r.body.Size(), op.Body.structure, op.Body.perValue, op.Body.Cost(-1))
		}
	}
	if bodies != 42 {
		t.Errorf("%d operations take a body, the contract declares 42", bodies)
	}
}

// A body's limits are declared beside its schema, and the two must agree:
// limits that refuse a body the schema allows would turn a valid request
// into "too large". So the server does not start unless each limit holds
// the largest body the schema's own bounds allow, or with no limits at all.
func TestABodysLimitsMustHoldTheLargestBodyItsSchemaAllows(t *testing.T) {
	const method, pattern = "POST", "/api/v1/applications"
	compileWith := func(limits any) error {
		doc := contract(t)
		request := doc.Paths.Value(pattern).GetOperation(method).RequestBody.Value
		if limits == nil {
			delete(request.Extensions, LimitsExtension)
		} else {
			request.Extensions[LimitsExtension] = limits
		}
		_, err := Compile(doc, method, pattern, reflect.TypeFor[generated.CreateApplicationJSONRequestBody]())
		return err
	}
	op, err := Compile(contract(t), method, pattern, reflect.TypeFor[generated.CreateApplicationJSONRequestBody]())
	if err != nil {
		t.Fatal(err)
	}
	largest := op.Body.root.largest(0)
	if largest.Bytes < 1000 || largest.Values < 10 || largest.Depth < 3 {
		t.Fatalf("the schema's largest body is %+v: expected one with members, a list and text", largest)
	}
	if err := compileWith(largest); err != nil {
		t.Errorf("limits of exactly the largest body, %+v: %v", largest, err)
	}
	for name, limits := range map[string]any{
		"a byte short":  Limits{largest.Bytes - 1, largest.Values, largest.Depth},
		"a value short": Limits{largest.Bytes, largest.Values - 1, largest.Depth},
		"a level short": Limits{largest.Bytes, largest.Values, largest.Depth - 1},
		"no limits":     nil,
		"no depth":      map[string]any{"bytes": largest.Bytes, "values": largest.Values},
	} {
		if err := compileWith(limits); err == nil {
			t.Errorf("%s: the operation compiles", name)
		}
	}
}

// Who may call an operation is declared once, in the contract, as
// x-capability: an operation that declares nothing, or a capability the
// contract's Capability enum does not list, does not compile, so the server
// never starts with an operation whose caller is unknown.
func TestAnOperationMustDeclareACapabilityTheContractLists(t *testing.T) {
	const method, pattern = "POST", "/api/v1/applications"
	compileWith := func(capability any) (*Operation, error) {
		doc := contract(t)
		declared := doc.Paths.Value(pattern).GetOperation(method)
		if capability == nil {
			delete(declared.Extensions, CapabilityExtension)
		} else {
			declared.Extensions[CapabilityExtension] = capability
		}
		return Compile(doc, method, pattern, reflect.TypeFor[generated.CreateApplicationJSONRequestBody]())
	}
	for _, refused := range []any{nil, "", "profile:read", "applications:delete", "Public", true} {
		if _, err := compileWith(refused); err == nil {
			t.Errorf("x-capability %#v: the operation compiles", refused)
		}
	}
	for _, declared := range []Capability{Public, Session, Agent, "applications:manage", "system:manage"} {
		op, err := compileWith(string(declared))
		if err != nil || op.Capability != declared {
			t.Errorf("x-capability %q: %+v (%v)", declared, op, err)
		}
	}
}
