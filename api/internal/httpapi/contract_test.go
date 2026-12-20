package httpapi

import (
	"bytes"
	"cmp"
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
	"github.com/ohmyrasp/control-plane/internal/plan"
)

// routeContract is what the spec declares for one route, as these tests
// read it: the operation it serves, its parameters, and the schema and
// limits of its JSON body, nil and none when it declares no body.
type routeContract struct {
	method, pattern string
	operation       string
	parameters      openapi3.Parameters
	body            *openapi3.Schema
	limits          plan.Limits
}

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
		contract.body = body.Value.Content.Get("application/json").Schema.Value
		encoded, err := json.Marshal(body.Value.Extensions[plan.LimitsExtension])
		if err == nil {
			err = json.Unmarshal(encoded, &contract.limits)
		}
		if err != nil {
			return routeContract{}, err
		}
	}
	return contract, nil
}

// bodyPlan is how the server reads the body of the operation named name.
func bodyPlan(t testing.TB, name string) *plan.Body {
	t.Helper()
	for pattern, item := range spec.Paths.Map() {
		for method, op := range item.Operations() {
			if strictName(op.OperationID) != name {
				continue
			}
			body, err := bodyType(name)
			if err != nil {
				t.Fatal(err)
			}
			read, err := plan.Compile(spec, method, pattern, body, operations[name].principal != principalAgent)
			if err != nil || read.Body == nil {
				t.Fatalf("%s: no body is read: %v", name, err)
			}
			return read.Body
		}
	}
	t.Fatalf("the contract declares no operation %s", name)
	return nil
}

// What reading a console body can cost is what its schema allows, not only
// what its limits do, when every collection it can carry declares its size:
// every array its maxItems, every object that takes members it does not
// name its maxProperties. A collection past its size is one failure, and
// nothing of it is kept.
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

// consoleRequestSchemas calls check with every schema a console request can
// carry, once, and where it is first found. Agent requests are read by
// their shape alone (their contract is frozen); their limits bound them.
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
	client, dispatched := newRecordingClient(t, NewServer(testStore(t, time.Now), discardLogger()))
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
	// A deletion removes what later requests name (env_default), so
	// deletions go after every other request, and Logout, which ends the
	// session the others use, goes last.
	order := func(c routeContract) int {
		switch {
		case c.operation == "Logout":
			return 2
		case c.method == http.MethodDelete:
			return 1
		}
		return 0
	}
	slices.SortStableFunc(routes, func(a, b routeContract) int {
		return cmp.Or(cmp.Compare(order(a), order(b)), strings.Compare(a.operation, b.operation))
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

// The limits of a policy hold a version at the encoded-size limit: 500
// rules, the most the contract allows, from the built-in catalogue, each
// with its own id and name and a description long enough that their
// encoding is just under 512 KiB. The rule validator accepts them, and the
// edge passes them to the handlers written compactly, as the console sends
// them, and indented with HTML escaped, as another client may: each handler
// receives every rule, in order, with its id, name and description, and
// the note, and they validate and store them. The second stores the same
// rules, so it creates nothing and answers with the first's version.
func TestAPolicysLimitsHoldOneAtTheEncodedSizeLimit(t *testing.T) {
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
		t.Fatalf("expected the rule validator to accept the rules, got %v", validation.Problems[:min(3, len(validation.Problems))])
	}
	versionNote := strings.Repeat("n", int(*spec.Components.Schemas["PolicyVersionCreate"].Value.Properties["note"].Value.MaxLength))
	version := map[string]any{"based_on_latest": 1, "rules": ruleSet, "note": versionNote}
	var compact, indented bytes.Buffer
	compactEncoder := json.NewEncoder(&compact)
	compactEncoder.SetEscapeHTML(false)
	indentedEncoder := json.NewEncoder(&indented)
	indentedEncoder.SetIndent("", "\t")
	if compactEncoder.Encode(version) != nil {
		t.Fatal("encode the policy version")
	}
	// The second is drafted on the version the first makes.
	version["based_on_latest"] = 2
	if indentedEncoder.Encode(version) != nil {
		t.Fatal("encode the policy version")
	}
	client, dispatched := newRecordingClient(t, NewServer(testStore(t, time.Now), discardLogger()))
	token := client.login(t)
	policyID := client.createPolicy(t, "Largest", []control.Rule{{Name: "Log", Hook: "command", Action: "log", Expression: "x"}})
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
	for i, body := range []*bytes.Buffer{&compact, &indented} {
		t.Logf("a policy version of %d bytes with rules of %d, of a limit of %d", body.Len(), encoded, bodyPlan(t, "CreatePolicyVersion").Limits.Bytes)
		if rec := client.rawBody(t, http.MethodPost, "/api/v1/policies/validate", token, nil, body.String()); rec.Code != http.StatusOK {
			t.Fatalf("validate: expected 200, got %d: %.300s", rec.Code, rec.Body.String())
		}
		rec := client.rawBody(t, http.MethodPost, "/api/v1/policies/"+policyID+"/versions", token, nil, body.String())
		if want := []int{http.StatusCreated, http.StatusOK}[i]; rec.Code != want {
			t.Fatalf("create version: expected %d, got %d: %.300s", want, rec.Code, rec.Body.String())
		}
		if version := decodeBody(t, rec)["version"]; version != float64(2) {
			t.Fatalf("expected the rules stored as version 2, got %v", version)
		}
		created := dispatched.take("CreatePolicyVersion")
		validated := dispatched.take("ValidatePolicyRules")
		if len(created) != 1 || len(validated) != 1 {
			t.Fatalf("expected each policy version to reach both handlers once, reached %d and %d times", len(created), len(validated))
		}
		version := created[0].(generated.CreatePolicyVersionRequestObject)
		if note := version.Body.Note; version.PolicyID != policyID || note == nil || *note != versionNote {
			t.Fatalf("expected the handler to receive policy %s with its note, got %q", policyID, version.PolicyID)
		}
		sameRules("CreatePolicyVersion", version.Body.Rules)
		sameRules("ValidatePolicyRules", validated[0].(generated.ValidatePolicyRulesRequestObject).Body.Rules)
	}
}

// The uri format is checked as an http(s) URL (control.ValidateHTTPURL), so
// every schema the contract formats as uri must be one: its pattern says so.
func TestEveryURIIsAnHTTPURL(t *testing.T) {
	seen := map[*openapi3.Schema]bool{}
	uris := 0
	var visit func(where string, schema *openapi3.Schema)
	visit = func(where string, schema *openapi3.Schema) {
		if schema == nil || seen[schema] {
			return
		}
		seen[schema] = true
		if schema.Format == "uri" {
			uris++
			if schema.Pattern != "^https?://" {
				t.Errorf("%s is a uri without the pattern ^https?://", where)
			}
		}
		for _, child := range slices.Concat(schema.AllOf, schema.AnyOf, schema.OneOf, []*openapi3.SchemaRef{schema.Not, schema.Items, schema.AdditionalProperties.Schema}) {
			if child != nil {
				visit(where, child.Value)
			}
		}
		for name, property := range schema.Properties {
			visit(where+"."+name, property.Value)
		}
	}
	for name, schema := range spec.Components.Schemas {
		visit(name, schema.Value)
	}
	for path, item := range spec.Paths.Map() {
		for method, operation := range item.Operations() {
			for _, parameter := range slices.Concat(item.Parameters, operation.Parameters) {
				visit(method+" "+path+" "+parameter.Value.Name, parameter.Value.Schema.Value)
			}
			if operation.RequestBody != nil {
				for _, media := range operation.RequestBody.Value.Content {
					visit(method+" "+path+" body", media.Schema.Value)
				}
			}
		}
	}
	if uris == 0 {
		t.Fatal("expected the contract to format some URL as uri")
	}
}
