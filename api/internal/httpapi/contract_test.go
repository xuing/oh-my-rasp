package httpapi

import (
	"bytes"
	"encoding/json"
	"fmt"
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
	"github.com/ohmyrasp/control-plane/internal/generated"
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

// The edge bounds the work of validating a console request by the sizes its
// contract declares (schemaSet), so every collection a console request can
// carry declares one: every array its maxItems, every object that takes
// members it does not name its maxProperties. Then the schema engine's
// failures number at most those sizes times the members they hold.
func TestEveryConsoleRequestCollectionDeclaresItsSize(t *testing.T) {
	consoleRequestSchemas(t, func(where string, schema *openapi3.Schema) {
		if len(schema.OneOf) > 0 || len(schema.AnyOf) > 0 || schema.Not != nil {
			t.Errorf("%s uses oneOf, anyOf or not, whose sizes the edge does not hold a body to", where)
		}
		if schema.Type.Is(openapi3.TypeArray) && schema.MaxItems == nil {
			t.Errorf("%s is an array without maxItems", where)
		}
		// A list of distinct values of an enum holds them all at most.
		if items := schema.Items; schema.UniqueItems && items != nil && len(items.Value.Enum) > 0 && schema.MaxItems != nil && *schema.MaxItems != uint64(len(items.Value.Enum)) {
			t.Errorf("%s lists distinct values of an enum of %d with maxItems %d", where, len(items.Value.Enum), *schema.MaxItems)
		}
		if takesAnyMember(schema) && schema.MaxProps == nil {
			t.Errorf("%s takes members it does not name without maxProperties", where)
		}
	})
	// The decision model takes each semantic hook once.
	if hooks := spec.Components.Schemas["DecisionModelInput"].Value.Properties["enabled_hooks"].Value; *hooks.MaxItems != uint64(len(control.SemanticDecisionHooks)) {
		t.Errorf("DecisionModelInput.enabled_hooks takes %d hooks, the domain knows %d", *hooks.MaxItems, len(control.SemanticDecisionHooks))
	}
}

// The edge refuses a console number the binder could not bind
// (canonicalNumbers) by checking integers against int64 and other numbers
// against float64, the types the binder binds an integer without a format
// and a double to. A number without format double binds to float32, which
// holds less, so no console request carries one, nor a narrower integer.
func TestEveryConsoleRequestNumberBindsAsTheEdgeChecksIt(t *testing.T) {
	consoleRequestSchemas(t, func(where string, schema *openapi3.Schema) {
		switch {
		case schema.Type.Is(openapi3.TypeNumber) && schema.Format != "double":
			t.Errorf("%s is a number of format %q, not double", where, schema.Format)
		case schema.Type.Is(openapi3.TypeInteger) && schema.Format != "" && schema.Format != "int64":
			t.Errorf("%s is an integer of format %q", where, schema.Format)
		}
	})
}

// consoleRequestSchemas calls check with every schema a console request can
// carry, once, and where it is first found. Agent requests are not
// validated against the contract (their contract is frozen); their budget
// bounds them alone.
func consoleRequestSchemas(t *testing.T, check func(where string, schema *openapi3.Schema)) {
	t.Helper()
	seen := map[*openapi3.Schema]bool{}
	var visit func(where string, schema *openapi3.Schema)
	visit = func(where string, schema *openapi3.Schema) {
		if schema == nil || seen[schema] {
			return
		}
		seen[schema] = true
		check(where, schema)
		for _, part := range schema.AllOf {
			visit(where, part.Value)
		}
		if schema.Items != nil {
			visit(where+"[]", schema.Items.Value)
		}
		if schema.AdditionalProperties.Schema != nil {
			visit(where+".*", schema.AdditionalProperties.Schema.Value)
		}
		for _, name := range slices.Sorted(maps.Keys(schema.Properties)) {
			visit(where+"."+name, schema.Properties[name].Value)
		}
	}
	for _, pattern := range slices.Sorted(maps.Keys(spec.Paths.Map())) {
		item := spec.Paths.Value(pattern)
		for _, method := range slices.Sorted(maps.Keys(item.Operations())) {
			contract, err := contractFor(method, pattern)
			if err != nil {
				t.Fatal(err)
			}
			if operations[contract.operation].principal == principalAgent {
				continue
			}
			for _, parameter := range contract.parameters {
				visit(contract.operation+" "+parameter.Value.Name, parameter.Value.Schema.Value)
			}
			visit(contract.operation+" body", contract.body)
		}
	}
}

// takesAnyMember reports whether schema is an object that takes members it
// does not name and binds them: additionalProperties true or a schema.
func takesAnyMember(schema *openapi3.Schema) bool {
	additional := schema.AdditionalProperties
	return additional.Schema != nil || additional.Has != nil && *additional.Has
}

// Every console and public operation has a contract the edge reads, and the
// smallest request that contract allows passes the edge, the generated
// binder and authorization, and reaches the operation's handler once, so no
// request the contract allows is refused.
func TestTheSmallestRequestEachContractAllowsReachesItsOperation(t *testing.T) {
	client, dispatched := newRecordingClient(t, NewServer(testMemoryStore(time.Now), discardLogger()))
	token := client.login(t)
	dispatched.take("Login")
	// An environment's scope is found from the environment, so its
	// operations name one that exists; every other id may name none.
	existing := map[string]string{"appID": "app_default", "envID": "env_default"}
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
			if op := operations[contract.operation]; op.principal != principalAgent {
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
			if id, ok := existing[parameter.Value.Name]; ok && strings.Contains(contract.pattern, "{envID}") {
				text = id
			}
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
		if requests := dispatched.take(contract.operation); len(requests) != 1 {
			t.Errorf("%s %s %s: expected its handler reached once, %d times, answering %d: %s", contract.operation, contract.method, target, len(requests), rec.Code, rec.Body.String())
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

// Each operation's body budget holds the largest body its schema allows,
// derived here from the schema's own bounds (largestBody), so no budget
// refuses a body the contract accepts. A member the schema leaves unbounded
// is bounded by the budget alone; agentReport also holds the daemon's
// largest batch.
func TestEveryBodyBudgetHoldsTheLargestBodyItsSchemaAllows(t *testing.T) {
	bodies := 0
	for pattern, item := range spec.Paths.Map() {
		for method := range item.Operations() {
			contract, err := contractFor(method, pattern)
			if err != nil {
				t.Fatal(err)
			}
			if contract.body == nil {
				continue
			}
			bodies++
			budget, largest := operations[contract.operation].body, largestBody(contract.body, 0)
			t.Logf("%-26s %8d bytes %6d values depth %d, of %8d %6d %2d", contract.operation, largest.bytes, largest.values, largest.depth, budget.bytes, budget.values, budget.depth)
			if largest.bytes > budget.bytes || largest.values > budget.values || largest.depth > budget.depth {
				t.Errorf("%s: its schema allows a body of %d bytes, %d values and depth %d; its budget takes %d, %d and %d", contract.operation, largest.bytes, largest.values, largest.depth, budget.bytes, budget.values, budget.depth)
			}
		}
	}
	if bodies != 41 {
		t.Errorf("expected the 41 bodies the contract declares, found %d", bodies)
	}
	const daemonBatchBytes = 2<<20 - 4096 // MAX_BATCH_PAYLOAD_BYTES, daemon/src/uploader/shipper.rs
	if agentReport.bytes < daemonBatchBytes {
		t.Errorf("agentReport takes %d bytes, the daemon sends batches of up to %d", agentReport.bytes, daemonBatchBytes)
	}
}

// bodyBound is the size of a JSON body: its bytes, its values and how deeply
// they nest, the document's own members at depth 1.
type bodyBound struct {
	bytes         int64
	values, depth int
}

// largestBody is the largest body schema allows by its own bounds, at
// depth, written by encoding/json: every string at its maxLength, each
// character escaped as six bytes (encoding/json writes <, > and & so, the
// longest any encoder writes a character), every array at its maxItems,
// every optional member present. A string, array or map the schema leaves
// unbounded counts at its least.
func largestBody(schema *openapi3.Schema, depth int) bodyBound {
	bound := bodyBound{values: 1, depth: depth}
	switch {
	case len(schema.Enum) > 0:
		for _, value := range schema.Enum {
			encoded, _ := json.Marshal(value)
			bound.bytes = max(bound.bytes, int64(len(encoded)))
		}
	case len(schema.AllOf) > 0:
		merged := *schema
		merged.AllOf, merged.Properties = nil, openapi3.Schemas{}
		for name, property := range schema.Properties {
			merged.Properties[name] = property
		}
		for _, part := range schema.AllOf {
			for name, property := range part.Value.Properties {
				merged.Properties[name] = property
			}
		}
		return largestBody(&merged, depth)
	case schema.Type.Is(openapi3.TypeString):
		bound.bytes = 2
		if schema.MaxLength != nil {
			bound.bytes += 6 * int64(*schema.MaxLength)
		}
	case schema.Type.Is(openapi3.TypeInteger):
		bound.bytes = int64(len("-9223372036854775808"))
	case schema.Type.Is(openapi3.TypeNumber):
		bound.bytes = int64(len("-1.7976931348623157e+308"))
	case schema.Type.Is(openapi3.TypeBoolean):
		bound.bytes = int64(len("false"))
	case schema.Type.Is(openapi3.TypeArray):
		bound.bytes = 2
		if schema.MaxItems != nil {
			item := largestBody(schema.Items.Value, depth+1)
			items := int64(*schema.MaxItems)
			bound.bytes += items * (item.bytes + 1)
			bound.values += int(items) * item.values
			bound.depth = max(bound.depth, item.depth)
		}
	default:
		bound.bytes = 2
		for name, property := range schema.Properties {
			member := largestBody(property.Value, depth+1)
			bound.bytes += int64(len(name)) + 4 + member.bytes
			bound.values += member.values
			bound.depth = max(bound.depth, member.depth)
		}
	}
	return bound
}

// The rules budget holds a policy version at the encoded-size limit: 500
// rules, the most the contract allows, from the built-in catalogue, each
// with its own id and name and a description long enough that their
// encoding is just under 512 KiB. The rule validator accepts them, and the
// edge passes them to the handler written compactly, as the console sends
// them, and indented with HTML escaped, as another client may: the handler
// receives every rule, in order, with its id, name and description, and
// the note, and answers as it does on this branch.
func TestTheRulesBudgetHoldsAPolicyAtTheEncodedSizeLimit(t *testing.T) {
	const encodedRulesLimit = 512 << 10
	catalogue := control.DefaultPolicyRules()
	ruleSchema := spec.Components.Schemas["PolicyVersionCreate"].Value.Properties["rules"].Value
	ruleSet := make([]control.Rule, *ruleSchema.MaxItems)
	for i := range ruleSet {
		ruleSet[i] = catalogue[i%len(catalogue)]
		ruleSet[i].ID = fmt.Sprintf("rul_largest_%03d", i)
		ruleSet[i].Name = fmt.Sprintf("%s (%03d)", ruleSet[i].Name, i)
	}
	pad := (encodedRulesLimit - len(mustJSON(t, ruleSet)) - 64) / len(ruleSet)
	for i := range ruleSet {
		ruleSet[i].Description += strings.Repeat(" Padding to the encoded-size limit.", pad/35+1)[:pad]
	}
	encoded := len(mustJSON(t, ruleSet))
	if encoded > encodedRulesLimit || encoded < encodedRulesLimit-1024 {
		t.Fatalf("expected rules just under %d bytes encoded, built %d", encodedRulesLimit, encoded)
	}
	if validation := control.ValidateRules(ruleSet); !validation.Valid {
		t.Fatalf("expected the rule validator to accept the rules, got %v", validation.Errors[:min(3, len(validation.Errors))])
	}
	versionNote := strings.Repeat("n", int(*spec.Components.Schemas["PolicyVersionCreate"].Value.Properties["note"].Value.MaxLength))
	version := map[string]any{"rules": ruleSet, "note": versionNote}
	var compact, indented bytes.Buffer
	compactEncoder := json.NewEncoder(&compact)
	compactEncoder.SetEscapeHTML(false)
	indentedEncoder := json.NewEncoder(&indented)
	indentedEncoder.SetIndent("", "\t")
	if compactEncoder.Encode(version) != nil || indentedEncoder.Encode(version) != nil {
		t.Fatal("encode the policy version")
	}
	client, dispatched := newRecordingClient(t, NewServer(testMemoryStore(time.Now), discardLogger()))
	token := client.login(t)
	sameRules := func(operation string, bound []generated.RuleInput) {
		t.Helper()
		if len(bound) != len(ruleSet) {
			t.Fatalf("%s: expected the handler to receive %d rules, got %d", operation, len(ruleSet), len(bound))
		}
		for i, rule := range bound {
			if rule.Id == nil || *rule.Id != ruleSet[i].ID || rule.Name != ruleSet[i].Name || rule.Description == nil || *rule.Description != ruleSet[i].Description {
				t.Fatalf("%s: rule %d reached the handler as %s, expected %s %q", operation, i, mustJSON(t, rule), ruleSet[i].ID, ruleSet[i].Name)
			}
		}
	}
	for _, body := range []*bytes.Buffer{&compact, &indented} {
		t.Logf("a policy version of %d bytes with rules of %d, of a budget of %d", body.Len(), encoded, rules.bytes)
		for _, target := range []string{"/api/v1/policies/pol_largest/versions", "/api/v1/policies/validate"} {
			rec := client.rawBody(t, http.MethodPost, target, token, nil, body.String())
			assertErrorBody(t, rec, http.StatusNotImplemented, map[string]any{"error": "not_implemented", "message": "This operation is not available on this server yet."})
		}
		created := dispatched.take("CreatePolicyVersion")
		validated := dispatched.take("ValidatePolicyRules")
		if len(created) != 1 || len(validated) != 1 {
			t.Fatalf("expected each policy version to reach both handlers once, reached %d and %d times", len(created), len(validated))
		}
		version := created[0].(generated.CreatePolicyVersionRequestObject)
		if note := version.Body.Note; version.PolicyID != "pol_largest" || note == nil || *note != versionNote {
			t.Fatalf("expected the handler to receive policy pol_largest with its note, got %q", version.PolicyID)
		}
		sameRules("CreatePolicyVersion", version.Body.Rules)
		sameRules("ValidatePolicyRules", validated[0].(generated.ValidatePolicyRulesRequestObject).Body.Rules)
	}
}
