package generated

import (
	"path/filepath"
	"regexp"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"
)

// Verbs an operationId may start with. Extend the list when an operation needs
// a new verb; the noun that follows names the resource.
var operationIDPattern = regexp.MustCompile(`^(login|logout|(list|get|create|update|delete|set|rotate|register|heartbeat|ingest|export|restore|purge|rollout|rollback|validate|test|cleanup)([A-Z][a-z0-9]+)+)$`)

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

func loadSpec(t *testing.T) *openapi3.T {
	t.Helper()
	doc, err := openapi3.NewLoader().LoadFromFile(filepath.Join(moduleRoot(t), "api", "openapi.yaml"))
	if err != nil {
		t.Fatalf("load spec: %v", err)
	}
	return doc
}
