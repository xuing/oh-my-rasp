package generated

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestGeneratedOpenAPIIsCurrent(t *testing.T) {
	root := moduleRoot(t)
	tempDir := t.TempDir()
	tempConfig := filepath.Join(tempDir, "oapi-codegen.yaml")
	tempOutput := filepath.Join(tempDir, "openapi.gen.go")
	config, err := os.ReadFile(filepath.Join(root, "api", "oapi-codegen.yaml"))
	if err != nil {
		t.Fatalf("read codegen config: %v", err)
	}
	config = bytes.Replace(config, []byte("output: internal/generated/openapi.gen.go"), []byte("output: "+filepath.ToSlash(tempOutput)), 1)
	if err := os.WriteFile(tempConfig, config, 0o600); err != nil {
		t.Fatalf("write temp codegen config: %v", err)
	}
	command := exec.Command("go", "run", "github.com/oapi-codegen/oapi-codegen/v2/cmd/oapi-codegen", "-config", tempConfig, filepath.Join(root, "api", "openapi.yaml"))
	command.Dir = root
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("run oapi-codegen: %v\n%s", err, output)
	}
	want, err := os.ReadFile(filepath.Join(root, "internal", "generated", "openapi.gen.go"))
	if err != nil {
		t.Fatalf("read checked-in generated file: %v", err)
	}
	got, err := os.ReadFile(tempOutput)
	if err != nil {
		t.Fatalf("read regenerated file: %v", err)
	}
	if !bytes.Equal(want, got) {
		t.Fatalf("generated OpenAPI code is stale; run go generate ./...")
	}
	if !strings.Contains(string(output), "OpenAPI 3.1") {
		t.Logf("oapi-codegen output: %s", output)
	}
}

func moduleRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("resolve caller")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
}

// The edge reads each request body once, into the value its operation
// takes (internal/plan), and hands it over with WithRequestBody. The
// generated code takes it from there: nothing in it reads a body.
func TestNoGeneratedHandlerReadsARequestBody(t *testing.T) {
	source, err := os.ReadFile(filepath.Join(moduleRoot(t), "internal", "generated", "openapi.gen.go"))
	if err != nil {
		t.Fatal(err)
	}
	for _, reader := range []string{"r.Body", "BindJSONBody", "json.NewDecoder", "io.ReadAll", "ParseForm", "MultipartReader"} {
		if bytes.Contains(source, []byte(reader)) {
			t.Errorf("the generated code reads a request body: it uses %s", reader)
		}
	}
	if handed := bytes.Count(source, []byte("request.Body = RequestBody[")); handed != 41 {
		t.Errorf("%d generated handlers take the body the edge read, the contract declares 41", handed)
	}
}
