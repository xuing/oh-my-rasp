package httpapi

import (
	"context"
	"fmt"
	"reflect"
	"strings"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/ohmyrasp/control-plane/internal/generated"
	"github.com/ohmyrasp/control-plane/internal/plan"
)

// spec is the contract the server serves: api/openapi.yaml as the generated
// package embeds it.
var spec = loadSpec()

func loadSpec() *openapi3.T {
	doc, err := generated.GetSpec()
	if err == nil {
		err = doc.Validate(context.Background())
	}
	if err != nil {
		panic(fmt.Sprintf("the embedded OpenAPI spec does not load: %v", err))
	}
	return doc
}

// plans holds the plan of every operation the contract declares, keyed by
// its strict name: who may call it and how its requests are read. The edge
// serves each route by its operation's plan, and authorize enforces its
// capability. A contract an operation does not compile from (plan.Compile)
// stops the server from starting.
var plans = compilePlans()

func compilePlans() map[string]*plan.Operation {
	compiled := map[string]*plan.Operation{}
	for pattern, item := range spec.Paths.Map() {
		for method, declared := range item.Operations() {
			name := strictName(declared.OperationID)
			body, err := bodyType(name)
			if err == nil {
				compiled[name], err = plan.Compile(spec, method, pattern, body)
			}
			if err != nil {
				panic(fmt.Sprintf("the contract's %s %s does not compile: %v", method, pattern, err))
			}
		}
	}
	return compiled
}

// bodyType is the Go type the handler of the operation named name takes as
// its request body, nil when it takes none: the type of the Body member of
// its request object, as the generator wrote it.
func bodyType(name string) (reflect.Type, error) {
	method, found := reflect.TypeFor[generated.StrictServerInterface]().MethodByName(name)
	if !found {
		return nil, fmt.Errorf("the generated server has no operation %s", name)
	}
	body, found := method.Type.In(1).FieldByName("Body")
	if !found {
		return nil, nil
	}
	return body.Type.Elem(), nil
}

// strictName is the name the generator gives the operation with this
// operationId: the spec's ids are lowerCamel verb-nouns, capitalized.
func strictName(operationID string) string {
	return strings.ToUpper(operationID[:1]) + operationID[1:]
}
