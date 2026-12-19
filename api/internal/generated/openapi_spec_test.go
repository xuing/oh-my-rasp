package generated

import (
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"
)

// Verbs an operationId may start with. Extend the list when an operation needs
// a new verb; the noun that follows names the resource.
var operationIDPattern = regexp.MustCompile(`^(login|logout|(list|get|create|update|delete|set|rotate|register|heartbeat|ingest|export|restore|purge|validate|test|cleanup|change|preview|reset)([A-Z][a-z0-9]+)+)$`)

func TestSpecServesFromRelativeRoot(t *testing.T) {
	doc := loadSpec(t)
	if len(doc.Servers) != 1 || doc.Servers[0].URL != "/" {
		t.Fatalf("expected a single relative server \"/\", got %#v", doc.Servers)
	}
}

func TestSpecOperationIDsAreUniqueVerbNouns(t *testing.T) {
	doc := loadSpec(t)
	seen := map[string]string{}
	for path, item := range doc.Paths.Map() {
		for method, operation := range item.Operations() {
			where := method + " " + path
			id := operation.OperationID
			if !operationIDPattern.MatchString(id) {
				t.Errorf("%s: operationId %q is not a lowerCamel verb-noun", where, id)
			}
			if previous, ok := seen[id]; ok {
				t.Errorf("%s: operationId %q already used by %s", where, id, previous)
			}
			seen[id] = where
		}
	}
	if len(seen) == 0 {
		t.Fatal("spec has no operations")
	}
}

func TestSpecErrorResponsesUseTheSharedComponents(t *testing.T) {
	doc := loadSpec(t)
	for name, response := range doc.Components.Responses {
		media := response.Value.Content.Get("application/json")
		if media == nil || media.Schema == nil || media.Schema.Ref != "#/components/schemas/Error" {
			t.Errorf("shared response %s must carry the Error schema", name)
		}
	}
	if doc.Components.Responses["TooManyRequests"].Value.Headers["Retry-After"] == nil {
		t.Error("TooManyRequests must declare the Retry-After header")
	}
	for path, item := range doc.Paths.Map() {
		for method, operation := range item.Operations() {
			where := method + " " + path
			declared := operation.Responses.Map()
			for status, response := range declared {
				if status < "400" {
					continue
				}
				if !strings.HasPrefix(response.Ref, "#/components/responses/") {
					t.Errorf("%s: %s must reference a shared error response", where, status)
				}
			}
			var required []string
			if operation.Security == nil {
				required = append(required, "401", "403", "429", "500")
			}
			if operation.RequestBody != nil || bindingCanReject(append(item.Parameters, operation.Parameters...)) {
				required = append(required, "400")
			}
			for _, status := range required {
				if declared[status] == nil {
					t.Errorf("%s: missing %s response", where, status)
				}
			}
		}
	}
}

// bindingCanReject reports whether the generated router can refuse a request
// while binding these path and query parameters: one is required, or its
// value must parse as a number, a boolean or a date.
func bindingCanReject(parameters openapi3.Parameters) bool {
	for _, ref := range parameters {
		parameter := ref.Value
		if parameter.In != openapi3.ParameterInPath && parameter.In != openapi3.ParameterInQuery {
			continue
		}
		if parameter.In == openapi3.ParameterInQuery && parameter.Required {
			return true
		}
		schema := parameter.Schema.Value
		if schema.Type.Is(openapi3.TypeArray) {
			schema = schema.Items.Value
		}
		if schema.Type.Includes(openapi3.TypeInteger) || schema.Type.Includes(openapi3.TypeNumber) || schema.Type.Includes(openapi3.TypeBoolean) ||
			schema.Format == "date-time" || schema.Format == "date" {
			return true
		}
	}
	return false
}

func loadSpec(t *testing.T) *openapi3.T {
	t.Helper()
	doc, err := openapi3.NewLoader().LoadFromFile(filepath.Join(moduleRoot(t), "api", "openapi.yaml"))
	if err != nil {
		t.Fatalf("load spec: %v", err)
	}
	return doc
}
