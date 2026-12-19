package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/ohmyrasp/control-plane/internal/control"
)

// validateRequest checks request schemas with the schema engine of OpenAPI
// 3.0 documents, which knows no keyword only JSON Schema 2020-12 adds and
// reads no "null" in a list of types. A request schema that used one would
// be checked as if it did not, so none may.
func TestRequestSchemasNeedNoJSONSchema2020(t *testing.T) {
	only2020 := []string{"const", "prefixItems", "contains", "minContains", "maxContains", "patternProperties", "dependentSchemas", "propertyNames",
		"unevaluatedItems", "unevaluatedProperties", "if", "then", "else", "dependentRequired", "$defs", "$dynamicRef", "$dynamicAnchor", "contentSchema"}
	seen := map[*openapi3.Schema]bool{}
	var visit func(where string, schema *openapi3.Schema)
	visit = func(where string, schema *openapi3.Schema) {
		if schema == nil || seen[schema] {
			return
		}
		seen[schema] = true
		encoded, err := json.Marshal(schema)
		if err != nil {
			t.Fatal(err)
		}
		var keywords map[string]any
		if err := json.Unmarshal(encoded, &keywords); err != nil {
			t.Fatal(err)
		}
		for _, keyword := range only2020 {
			if _, used := keywords[keyword]; used {
				t.Errorf("%s uses %s", where, keyword)
			}
		}
		if schema.Type.Includes(openapi3.TypeNull) {
			t.Errorf("%s lists null among its types", where)
		}
		children := slices.Concat(schema.AllOf, schema.AnyOf, schema.OneOf, []*openapi3.SchemaRef{schema.Not, schema.Items, schema.AdditionalProperties.Schema})
		for _, name := range slices.Sorted(maps.Keys(schema.Properties)) {
			children = append(children, schema.Properties[name])
		}
		for _, child := range children {
			if child != nil {
				visit(where, child.Value)
			}
		}
	}
	for pattern, item := range spec.Paths.Map() {
		for method := range item.Operations() {
			contract, err := contractFor(method, pattern)
			if err != nil {
				t.Fatal(err)
			}
			for _, parameter := range contract.parameters {
				visit(method+" "+pattern+" "+parameter.Value.Name, parameter.Value.Schema.Value)
			}
			visit(method+" "+pattern+" body", contract.body)
		}
	}
}

// Every console operation has a contract the edge reads, and the smallest
// request that contract allows passes the edge and the generated binder and
// reaches the operation, so no request the contract allows is refused.
// Public operations pass the edge too.
func TestTheSmallestRequestEachContractAllowsReachesItsOperation(t *testing.T) {
	client := newTestClient(t)
	token := client.login(t)
	reached := map[string]bool{}
	for name, op := range operations {
		if op.principal != principalUser {
			continue
		}
		original := op
		op.scope.check = func(context.Context, *access, any) error {
			reached[name] = true
			return nil
		}
		operations[name] = op
		t.Cleanup(func() { operations[name] = original })
	}
	var routes []routeContract
	for pattern, item := range spec.Paths.Map() {
		for method := range item.Operations() {
			contract, err := contractFor(method, pattern)
			if err != nil {
				t.Fatal(err)
			}
			if declared := item.GetOperation(method).RequestBody != nil; declared != (contract.body != nil) {
				t.Errorf("%s: the spec declares a body (%v), the contract reads one (%v)", contract.operation, declared, contract.body != nil)
			}
			if op := operations[contract.operation]; op.principal != principalAgent && contract.operation != "GetMetrics" {
				routes = append(routes, contract)
			}
		}
	}
	// Logout ends the session the other requests use, so it goes last.
	slices.SortStableFunc(routes, func(a, b routeContract) int {
		return strings.Compare(strconv.FormatBool(a.operation == "Logout")+a.operation, strconv.FormatBool(b.operation == "Logout")+b.operation)
	})
	for _, contract := range routes {
		op := operations[contract.operation]
		target := contract.pattern
		query := []string{}
		for _, parameter := range contract.parameters {
			if !parameter.Value.Required {
				continue
			}
			text := strings.Trim(string(mustJSON(t, minimalValue(t, parameter.Value.Schema.Value))), `"`)
			if parameter.Value.In == openapi3.ParameterInPath {
				target = strings.Replace(target, "{"+parameter.Value.Name+"}", text, 1)
			} else {
				query = append(query, parameter.Value.Name+"="+text)
			}
		}
		if len(query) > 0 {
			target += "?" + strings.Join(query, "&")
		}
		var body []byte
		if contract.body != nil {
			body = mustJSON(t, minimalValue(t, contract.body))
		}
		request := httptest.NewRequest(contract.method, target, bytes.NewReader(body))
		request.Header.Set("Content-Type", "application/json")
		if op.principal == principalUser {
			request.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		client.handler.ServeHTTP(rec, request)
		if op.principal == principalUser && !reached[contract.operation] || rec.Code == http.StatusBadRequest {
			t.Errorf("%s %s %s: expected the operation to be reached, got %d: %s", contract.operation, contract.method, target, rec.Code, rec.Body.String())
		}
	}
}

// minimalValue is the smallest value schema allows: the first value of an
// enum; every required member, and members enough for minProperties; items
// enough for minItems, each different; a string that matches the format or
// pattern and has characters enough; a number at its lower bound.
func minimalValue(t *testing.T, schema *openapi3.Schema) any {
	t.Helper()
	if len(schema.Enum) > 0 {
		return schema.Enum[0]
	}
	switch {
	case schema.Type.Is(openapi3.TypeObject) || len(schema.AllOf) > 0:
		required := slices.Clone(schema.Required)
		properties := openapi3.Schemas{}
		maps.Copy(properties, schema.Properties)
		for _, part := range schema.AllOf {
			required = append(required, part.Value.Required...)
			maps.Copy(properties, part.Value.Properties)
		}
		object := map[string]any{}
		for _, name := range required {
			object[name] = minimalValue(t, properties[name].Value)
		}
		for _, name := range slices.Sorted(maps.Keys(properties)) {
			if uint64(len(object)) >= schema.MinProps {
				break
			}
			if _, set := object[name]; !set {
				object[name] = minimalValue(t, properties[name].Value)
			}
		}
		return object
	case schema.Type.Is(openapi3.TypeArray):
		items := []any{}
		for i := range schema.MinItems {
			item := minimalValue(t, schema.Items.Value)
			if text, ok := item.(string); ok && i > 0 {
				item = text + strconv.FormatUint(i, 10)
			}
			if len(schema.Items.Value.Enum) > int(i) {
				item = schema.Items.Value.Enum[i]
			}
			items = append(items, item)
		}
		return items
	case schema.Type.Is(openapi3.TypeString):
		return sampleText(t, schema)
	case schema.Type.Is(openapi3.TypeInteger), schema.Type.Is(openapi3.TypeNumber):
		low := 1.0
		switch {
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
		return false
	}
	t.Fatalf("no minimal value for a schema of type %v", schema.Type)
	return nil
}

func sampleText(t *testing.T, schema *openapi3.Schema) string {
	t.Helper()
	switch schema.Format {
	case "date-time":
		return "2026-05-01T00:00:00Z"
	case "email":
		return "edge@example.test"
	case "uri":
		return "https://example.test/edge"
	}
	for _, sample := range []string{"edge", "https://example.test/edge", "1.0.0"} {
		for uint64(len(sample)) < schema.MinLength {
			sample += "-"
		}
		if schema.Pattern == "" || regexp.MustCompile(schema.Pattern).MatchString(sample) {
			return sample
		}
	}
	t.Fatalf("no sample text matches %q", schema.Pattern)
	return ""
}

func mustJSON(t *testing.T, value any) []byte {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

// The largest console request is a policy version at its maximum rule
// count, built here from the spec's limits: as many rules as rules.maxItems
// allows, each with the longest members of the built-in catalogue and as
// many predicates as when.maxItems allows, each predicate value a regex at
// the length the agents accept (declarative.MaxRegexLen) made of the
// character JSON escapes at the most cost a browser pays, a backslash, and
// the longest note. consoleBodyLimit holds it, and the edge reads it whole.
func TestConsoleBodyLimitHoldsTheLargestPolicyVersion(t *testing.T) {
	body := spec.Components.Schemas["PolicyVersionCreate"].Value
	ruleSchema := body.Properties["rules"].Value
	predicates := *ruleSchema.Items.Value.Properties["when"].Value.MaxItems
	longest := map[string]any{}
	for _, rule := range control.DefaultPolicyRules() {
		var members map[string]any
		if err := json.Unmarshal(mustJSON(t, rule), &members); err != nil {
			t.Fatal(err)
		}
		for name, value := range members {
			if _, declared := ruleSchema.Items.Value.Properties[name]; declared && len(mustJSON(t, value)) > len(mustJSON(t, longest[name])) {
				longest[name] = value
			}
		}
	}
	when := make([]any, predicates)
	for i := range when {
		when[i] = map[string]any{"field": "request.correlated", "op": "not_contains", "value": strings.Repeat(`\\`, 256)}
	}
	longest["when"] = when
	rules := make([]any, *ruleSchema.MaxItems)
	for i := range rules {
		rules[i] = longest
	}
	var encoded bytes.Buffer
	encoder := json.NewEncoder(&encoded)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(map[string]any{"rules": rules, "note": strings.Repeat(`\`, int(*body.Properties["note"].Value.MaxLength))}); err != nil {
		t.Fatal(err)
	}
	t.Logf("the largest policy version is %d bytes of %d (%d rules of %d predicates)", encoded.Len(), consoleBodyLimit, len(rules), predicates)
	if encoded.Len() > consoleBodyLimit {
		t.Fatalf("the largest policy version, %d bytes, exceeds consoleBodyLimit, %d", encoded.Len(), consoleBodyLimit)
	}
	client := newTestClient(t)
	start := time.Now()
	rec := client.rawBody(t, http.MethodPost, "/api/v1/policies/pol_largest/versions", client.login(t), nil, encoded.String())
	if rec.Code == http.StatusBadRequest {
		t.Fatalf("expected the largest policy version to pass the edge, got %d: %s", rec.Code, rec.Body.String())
	}
	t.Logf("the edge read, checked and validated it in %v", time.Since(start))
}
