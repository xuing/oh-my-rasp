package httpapi

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"net/http"
	"path"
	"strings"
	"time"
)

// consoleHeaders go with every file of the console. It loads only its own
// scripts and styles and calls only this server, so 'self' suffices; styles
// keep 'unsafe-inline' because the toaster injects its stylesheet at runtime.
var consoleHeaders = map[string]string{
	"Content-Security-Policy": "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'; object-src 'none'",
	"X-Content-Type-Options":  "nosniff",
	"X-Frame-Options":         "DENY",
	"Referrer-Policy":         "strict-origin-when-cross-origin",
	"Permissions-Policy":      "geolocation=(), microphone=(), camera=()",
}

// WithConsole serves the built web console beside the API, so one address is
// both and the console needs no proxy to reach the API.
func (s *Server) WithConsole(files fs.FS) (*Server, error) {
	if _, err := fs.Stat(files, "index.html"); err != nil {
		return nil, fmt.Errorf("the console is not built: %w", err)
	}
	s.console = files
	return s, nil
}

// servesConsole says whether a path no operation serves is the console's.
func (s *Server) servesConsole(r *http.Request) bool {
	return s.console != nil && (r.Method == http.MethodGet || r.Method == http.MethodHead) &&
		!strings.HasPrefix(r.URL.Path, "/api/") && !strings.HasPrefix(r.URL.Path, "/v1/")
}

// serveConsole answers with the file at the path, or with index.html, whose
// router knows the console's pages. Files under assets/ are named by their
// content, so they are kept for good and a missing one is an error, not a
// page. Every other file is asked for again on each load: after an upgrade or
// a downgrade no browser keeps an index that names assets this server does not
// have. The tag is the content's, because a downgrade's files are older.
func (s *Server) serveConsole(w http.ResponseWriter, r *http.Request) {
	for name, value := range consoleHeaders {
		w.Header().Set(name, value)
	}
	name := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
	asset := strings.HasPrefix(name, "assets/")
	content, err := fs.ReadFile(s.console, name)
	if err != nil && asset {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		name = "index.html"
		if content, err = fs.ReadFile(s.console, name); err != nil {
			s.writeError(w, err)
			return
		}
	}
	w.Header().Set("Cache-Control", "no-cache")
	if asset {
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	}
	sum := sha256.Sum256(content)
	w.Header().Set("ETag", `"`+hex.EncodeToString(sum[:16])+`"`)
	http.ServeContent(w, r, name, time.Time{}, bytes.NewReader(content))
}
