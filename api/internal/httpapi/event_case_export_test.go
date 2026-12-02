package httpapi

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/generated"
)

func TestExportEventCaseSanitizesSecretsAndEnforcesRBAC(t *testing.T) {
	store := testMemoryStore(time.Now)
	handler := NewServer(store, slog.New(slog.NewTextHandler(bytes.NewBuffer(nil), nil))).Routes()

	// Seed a security event containing secrets that must be redacted on export.
	seeded, err := store.IngestEvent(t.Context(), control.SecurityEvent{
		Type:          "attack",
		ApplicationID: "app_default",
		EnvironmentID: "env_default",
		AgentID:       "agt_test_1",
		Hook:          "sql",
		Algorithm:     "java8_sql_statement_injection",
		Severity:      "high",
		Message:       "Matched query with Bearer supersecret12345 and user@corp.example.com",
		OccurredAt:    time.Now().UTC(),
		Attributes: map[string]any{
			"uri":           "/api/orders",
			"query":         "id=10",
			"authorization": "Bearer topsecret9999",
			"cookie":        "JSESSIONID=secret-cookie-value",
			"payload":       "https://admin:hunter2@db.internal/app",
			"jwt_note":      "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3OCJ9.signature12345",
		},
	})
	if err != nil {
		t.Fatalf("seed event: %v", err)
	}

	for range 1001 {
		if _, err := store.IngestEvent(t.Context(), control.SecurityEvent{Type: "attack", OccurredAt: seeded.OccurredAt.Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
	}

	// 1. Unauthenticated caller must get 401.
	reqUnauth := httptest.NewRequest(http.MethodPost, "/api/v1/events/"+seeded.ID+"/export-case", strings.NewReader(`{"kind":"benign"}`))
	reqUnauth.Header.Set("Content-Type", "application/json")
	recUnauth := httptest.NewRecorder()
	handler.ServeHTTP(recUnauth, reqUnauth)
	if recUnauth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauthenticated, got %d", recUnauth.Code)
	}

	// Login as admin (all human roles hold events:read).
	loginBody := bytes.NewBufferString(`{"email":"admin@ohmyrasp.local","password":"change-me"}`)
	loginReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", loginBody)
	loginReq.Header.Set("Content-Type", "application/json")
	loginRec := httptest.NewRecorder()
	handler.ServeHTTP(loginRec, loginReq)
	if loginRec.Code != http.StatusOK {
		t.Fatalf("admin login failed: %d %s", loginRec.Code, loginRec.Body.String())
	}
	var loginResp struct {
		Session struct {
			Token string `json:"token"`
		} `json:"session"`
	}
	if err := json.Unmarshal(loginRec.Body.Bytes(), &loginResp); err != nil {
		t.Fatalf("decode login: %v", err)
	}
	if loginResp.Session.Token == "" {
		t.Fatalf("empty session token from login: %s", loginRec.Body.String())
	}

	// 2. Export as benign FP feedback case -> 200 with strict redaction and TOML preview.
	req := httptest.NewRequest(http.MethodPost, "/api/v1/events/"+seeded.ID+"/export-case", strings.NewReader(`{"kind":"benign","case_name":"fp-order-query","include_toml":true}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+loginResp.Session.Token)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 export-case, got %d: %s", rec.Code, rec.Body.String())
	}
	raw := rec.Body.String()
	for _, secret := range []string{"supersecret12345", "topsecret9999", "secret-cookie-value", "hunter2", "signature12345", "user@corp.example.com"} {
		if strings.Contains(raw, secret) {
			t.Fatalf("exported case leaked secret %q in response: %s", secret, raw)
		}
	}
	var out struct {
		EventID        string         `json:"event_id"`
		Kind           string         `json:"kind"`
		RuleFamily     string         `json:"rule_family"`
		CaseName       string         `json:"case_name"`
		TomlPreview    string         `json:"toml_preview"`
		RedactedFields []string       `json:"redacted_fields"`
		SanitizedCase  map[string]any `json:"sanitized_case"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode export: %v", err)
	}
	if out.EventID != seeded.ID || out.Kind != "benign" || out.CaseName != "fp-order-query" {
		t.Fatalf("unexpected export header: %+v", out)
	}
	if !strings.Contains(out.TomlPreview, `expect = "allow"`) {
		t.Fatalf("expected benign TOML preview with expect=allow, got:\n%s", out.TomlPreview)
	}
	if len(out.RedactedFields) < 4 {
		t.Fatalf("expected >=4 redacted fields, got %v", out.RedactedFields)
	}

	// 3. Unknown event ID -> 404.
	req404 := httptest.NewRequest(http.MethodPost, "/api/v1/events/evt_missing/export-case", strings.NewReader(`{"kind":"attack"}`))
	req404.Header.Set("Content-Type", "application/json")
	req404.Header.Set("Authorization", "Bearer "+loginResp.Session.Token)
	rec404 := httptest.NewRecorder()
	handler.ServeHTTP(rec404, req404)
	if rec404.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown event, got %d", rec404.Code)
	}
}

func TestExportRedactionCorpus(t *testing.T) {
	data, err := os.ReadFile("testdata/case_export_redaction.json")
	if err != nil {
		t.Fatal(err)
	}
	var samples [][2]string
	if err := json.Unmarshal(data, &samples); err != nil {
		t.Fatal(err)
	}
	for _, pair := range samples {
		event := control.SecurityEvent{ID: "evt_sample", Hook: "request", Algorithm: "request_scanner", Message: pair[0],
			Attributes: map[string]any{"query": pair[0]}}
		exported, err := buildEventCaseExport(event, generated.EventCaseExportRequest{Kind: "benign"})
		if err != nil {
			t.Fatal(err)
		}
		if got := exported.SanitizedCase["message"]; got != pair[1] {
			t.Fatalf("redacted %q, want %q", got, pair[1])
		}
		if !slices.Contains(exported.RedactedFields, "message") {
			t.Fatal("missing field receipt")
		}
		data, err := json.Marshal(exported)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("EXPORT_SAMPLE %s", data)
	}
}
