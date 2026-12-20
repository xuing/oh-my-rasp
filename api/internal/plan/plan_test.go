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
		op, err := Compile(doc, r.method, r.pattern, r.body, !r.agent)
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
			op, err := Compile(doc, r.method, r.pattern, r.body, strict)
			if err != nil {
				t.Errorf("%s (strict %v): %v", r.name, strict, err)
				continue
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
	if bodies != 41 {
		t.Errorf("%d operations take a body, the contract declares 41", bodies)
	}
}
