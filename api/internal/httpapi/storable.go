package httpapi

import (
	"bytes"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/ohmyrasp/control-plane/internal/control"
)

const unstorableTextMessage = "must be UTF-8 text without NUL characters"

// refuseUnstorableText answers a console request that carries text no store
// can hold (control.StorableText) before any store sees it, so Postgres never
// receives it as a query argument. In the path it is an id that names
// nothing: 404, for every caller and both stores. In the query or the body it
// is a field error at its parameter or member. A JSON body cannot carry bytes
// that are not UTF-8 (decoding replaces them), only an escaped NUL.
func (s *Server) refuseUnstorableText(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if route := chi.RouteContext(r.Context()); route != nil && !allStorable(route.URLParams.Values) {
			s.writeError(w, control.ErrNotFound)
			return
		}
		query := r.URL.Query()
		for _, name := range slices.Sorted(maps.Keys(query)) {
			if !allStorable(query[name]) {
				s.writeError(w, control.InvalidField("/"+name, control.FieldInvalidFormat, unstorableTextMessage))
				return
			}
		}
		if r.Body != nil && r.Body != http.NoBody {
			raw, err := io.ReadAll(r.Body)
			if err != nil {
				writeErrorResponse(w, http.StatusBadRequest, "invalid_json", "Request body could not be read.", nil)
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(raw))
			if pointer, found := unstorableMember(raw); found {
				s.writeError(w, control.InvalidField(pointer, control.FieldInvalidFormat, unstorableTextMessage))
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func allStorable(values []string) bool {
	return !slices.ContainsFunc(values, func(value string) bool { return !control.StorableText(value) })
}

// unstorableMember finds the first string or member name of a JSON body that
// holds a NUL, and returns its JSON pointer. A body that is not JSON is left
// to the generated decoder.
func unstorableMember(raw []byte) (string, bool) {
	if !bytes.Contains(raw, []byte(`\u0000`)) {
		return "", false
	}
	var document any
	if json.Unmarshal(raw, &document) != nil {
		return "", false
	}
	return unstorableValue(document, "")
}

var jsonPointerEscaper = strings.NewReplacer("~", "~0", "/", "~1")

func unstorableValue(value any, pointer string) (string, bool) {
	switch value := value.(type) {
	case string:
		return pointer, !control.StorableText(value)
	case []any:
		for i, item := range value {
			if found, ok := unstorableValue(item, pointer+"/"+strconv.Itoa(i)); ok {
				return found, true
			}
		}
	case map[string]any:
		for _, name := range slices.Sorted(maps.Keys(value)) {
			member := pointer + "/" + jsonPointerEscaper.Replace(name)
			if !control.StorableText(name) {
				return member, true
			}
			if found, ok := unstorableValue(value[name], member); ok {
				return found, true
			}
		}
	}
	return "", false
}
