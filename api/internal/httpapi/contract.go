package httpapi

import (
	"context"
	"fmt"
	"strings"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/ohmyrasp/control-plane/internal/generated"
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

// routeContract is what the spec declares for one route: the operation it
// serves and the inputs the edge reads, checks and validates.
type routeContract struct {
	method, pattern string
	operation       string
	parameters      openapi3.Parameters
	// body is the schema of the JSON body, nil when the operation declares
	// none.
	body         *openapi3.Schema
	bodyRequired bool
}

// contractFor reads the contract of the route the generated router
// registers at method and pattern, which is the spec's path.
func contractFor(method string, pattern string) (routeContract, error) {
	var op *openapi3.Operation
	item := spec.Paths.Value(pattern)
	if item != nil {
		op = item.GetOperation(method)
	}
	if op == nil {
		return routeContract{}, fmt.Errorf("the spec declares no operation %s %s", method, pattern)
	}
	contract := routeContract{method: method, pattern: pattern, operation: strictName(op.OperationID)}
	for _, parameter := range item.Parameters {
		if op.Parameters.GetByInAndName(parameter.Value.In, parameter.Value.Name) == nil {
			contract.parameters = append(contract.parameters, parameter)
		}
	}
	contract.parameters = append(contract.parameters, op.Parameters...)
	if body := op.RequestBody; body != nil {
		media := body.Value.Content.Get("application/json")
		if media == nil || media.Schema == nil {
			return routeContract{}, fmt.Errorf("%s %s declares a body without a JSON schema", method, pattern)
		}
		contract.body, contract.bodyRequired = media.Schema.Value, body.Value.Required
	}
	return contract, nil
}

// strictName is the name the generator gives the operation with this
// operationId: the spec's ids are lowerCamel verb-nouns, capitalized.
func strictName(operationID string) string {
	return strings.ToUpper(operationID[:1]) + operationID[1:]
}
