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
