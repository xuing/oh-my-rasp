package httpapi

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

func consoleHandler(t *testing.T) http.Handler {
	t.Helper()
	server, err := NewServer(testStore(t, time.Now), discardLogger()).WithConsole(fstest.MapFS{
		"index.html":         {Data: []byte("<title>OhMyRASP Console</title>")},
		"favicon.svg":        {Data: []byte("<svg/>")},
		"assets/index-ab.js": {Data: []byte("run()")},
	})
	if err != nil {
		t.Fatal(err)
	}
	return server.Routes()
}

func TestServesTheConsoleBesideTheAPI(t *testing.T) {
	handler := consoleHandler(t)
	for _, test := range []struct {
		method, path, contentType, cache, body string
		status                                 int
	}{
		{"GET", "/", "text/html", "no-cache", "OhMyRASP Console", 200},
		{"GET", "/apps/app_1/threats", "text/html", "no-cache", "OhMyRASP Console", 200},
		{"HEAD", "/apps/app_1/threats", "text/html", "no-cache", "", 200},
		{"GET", "/favicon.svg", "image/svg+xml", "no-cache", "<svg/>", 200},
		{"GET", "/assets/index-ab.js", "text/javascript", "public, max-age=31536000, immutable", "run()", 200},
		// An old page may ask for an asset of another version: that is an error, never cached and never a page.
		{"GET", "/assets/index-old.js", "text/plain", "", "404", 404},
		{"GET", "/healthz", "application/json", "", "ok", 200},
		{"GET", "/api/v1/nothing", "application/json", "", "not_found", 404},
		{"GET", "/v1/nothing", "application/json", "", "not_found", 404},
		{"POST", "/apps/app_1", "application/json", "", "not_found", 404},
	} {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(test.method, test.path, nil))
		if rec.Code != test.status || !strings.HasPrefix(rec.Header().Get("Content-Type"), test.contentType) ||
			rec.Header().Get("Cache-Control") != test.cache || !strings.Contains(rec.Body.String(), test.body) {
			t.Errorf("%s %s: got %d %q cache %q body %q", test.method, test.path, rec.Code, rec.Header().Get("Content-Type"), rec.Header().Get("Cache-Control"), rec.Body.String())
		}
		if served := test.cache != ""; served != (rec.Header().Get("X-Frame-Options") == "DENY") && test.status == 200 {
			t.Errorf("%s %s: X-Frame-Options is %q", test.method, test.path, rec.Header().Get("X-Frame-Options"))
		}
	}
}

func TestAnUnchangedPageIsNotSentAgain(t *testing.T) {
	handler := consoleHandler(t)
	first := httptest.NewRecorder()
	handler.ServeHTTP(first, httptest.NewRequest(http.MethodGet, "/", nil))
	again := httptest.NewRequest(http.MethodGet, "/alerts", nil)
	again.Header.Set("If-None-Match", first.Header().Get("ETag"))
	second := httptest.NewRecorder()
	handler.ServeHTTP(second, again)
	if second.Code != http.StatusNotModified {
		t.Fatalf("expected 304, got %d", second.Code)
	}
}

func TestWithoutAConsoleOnlyTheAPIAnswers(t *testing.T) {
	if _, err := NewServer(testStore(t, time.Now), discardLogger()).WithConsole(fstest.MapFS{}); err == nil {
		t.Fatal("a console without index.html was accepted")
	}
	rec := httptest.NewRecorder()
	NewServer(testStore(t, time.Now), discardLogger()).Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", rec.Code)
	}
}

// The console's visitors reach the server through whatever proxy is in front
// of it, and must not reach the open metrics with it.
func TestAnAnonymousScrapeIsNotAnsweredThroughAProxy(t *testing.T) {
	handler := consoleHandler(t)
	direct := httptest.NewRecorder()
	handler.ServeHTTP(direct, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	proxied := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	proxied.Header.Set("X-Forwarded-For", "203.0.113.7")
	refused := httptest.NewRecorder()
	handler.ServeHTTP(refused, proxied)
	if direct.Code != http.StatusOK || refused.Code != http.StatusUnauthorized {
		t.Fatalf("expected 200 direct and 401 through a proxy, got %d and %d", direct.Code, refused.Code)
	}
}
