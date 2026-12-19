package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/go-chi/chi/v5"
	"github.com/ohmyrasp/control-plane/internal/control"
)

const (
	// consoleBodyLimit bounds a console request body. The largest legitimate
	// one is a policy version at its maximum rule count, about 8.9 MB
	// encoded (TestConsoleBodyLimitHoldsTheLargestPolicyVersion).
	consoleBodyLimit = 10 << 20
	// agentBodyLimit bounds an agent report. A batch of events or of rule
	// samples is the largest report an agent sends, so no single report
	// needs more.
	agentBodyLimit = 2 << 20
	// maxDocumentDepth is encoding/json's own nesting limit, so no body the
	// binder accepted before is refused for its depth.
	maxDocumentDepth = 10000
)

const unstorableTextMessage = "must be UTF-8 text without NUL characters"

var jsonPointerEscaper = strings.NewReplacer("~", "~0", "/", "~1")

// bodyError is a body that is not one JSON document; it answers invalid_json
// with its text.
type bodyError string

func (e bodyError) Error() string { return string(e) }

const (
	errMissingBody    bodyError = "Request body is required."
	errUnreadableBody bodyError = "Request body could not be read."
	errNotJSON        bodyError = "Request body is not valid JSON."
	errSecondDocument bodyError = "Request body must contain a single JSON value."
)

// canonicalPath hands every later reader of a request, the edge's checks and
// the generated binder alike, each path parameter as the binder binds it.
// When the client escapes more than it has to, chi matches the escaped path
// and the binder unescapes the parameter once; here it is unescaped once and
// the path no longer says it is escaped, so the binder takes it as it is.
func canonicalPath(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		route := chi.RouteContext(r.Context())
		if r.URL.RawPath == "" || route == nil {
			next.ServeHTTP(w, r)
			return
		}
		unescaped := route.URLParams
		unescaped.Values = make([]string, len(route.URLParams.Values))
		for i, value := range route.URLParams.Values {
			var err error
			if unescaped.Values[i], err = url.PathUnescape(value); err != nil {
				// RawPath always unescapes; a request built by hand that
				// does not reaches the binder as sent, and it refuses it.
				next.ServeHTTP(w, r)
				return
			}
		}
		canonicalRoute := *route
		canonicalRoute.URLParams = unescaped
		canonicalURL := *r.URL
		canonicalURL.RawPath = ""
		r = r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, &canonicalRoute))
		r.URL = &canonicalURL
		next.ServeHTTP(w, r)
	})
}

// canonicalInputs makes the rest of a request canonical once, after its
// caller is authenticated, so every later reader sees the same request. A
// path parameter no store can hold (control.StorableText) names nothing:
// 404. A declared query parameter holding such text is a field error;
// undeclared ones are ignored, as the binder ignores them. A body is read
// only when the operation declares one, bounded by limit, as exactly one
// JSON document, which then replaces it. Console requests are then validated
// against the operation's contract; agent requests keep their frozen
// contract and are not.
func (s *Server) canonicalInputs(contract routeContract, limit int64, validate bool) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if route := chi.RouteContext(r.Context()); route != nil && !allStorable(route.URLParams.Values) {
				s.writeError(w, control.ErrNotFound)
				return
			}
			query := r.URL.Query()
			if err := storableQuery(contract.parameters, query); err != nil {
				s.writeError(w, err)
				return
			}
			r, err := canonicalBody(w, r, contract, limit)
			if err != nil {
				s.writeRequestError(w, r, err)
				return
			}
			if validate {
				if err := validateRequest(r, contract, query); err != nil {
					s.writeError(w, err)
					return
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}

func allStorable(values []string) bool {
	return !slices.ContainsFunc(values, func(value string) bool { return !control.StorableText(value) })
}

// storableQuery refuses each declared query parameter that holds text no
// store can hold, at /<name>.
func storableQuery(parameters openapi3.Parameters, query url.Values) error {
	var fields []control.FieldError
	for _, parameter := range parameters {
		if parameter.Value.In == openapi3.ParameterInQuery && !allStorable(query[parameter.Value.Name]) {
			fields = append(fields, control.FieldError{Path: "/" + jsonPointerEscaper.Replace(parameter.Value.Name), Code: control.FieldInvalidFormat, Message: unstorableTextMessage})
		}
	}
	if len(fields) == 0 {
		return nil
	}
	return control.ValidationError{Fields: sortedFields(fields)}
}

// document is a request body the edge has read whole, parsed as exactly one
// JSON document and replaced by its canonical encoding. The generated binder
// binds the parsed document itself (runtime.BindJSONBody binds a body's
// ValidatedValue), so the handler receives exactly what the edge checked and
// validated, member names matched exactly.
type document struct {
	*bytes.Reader
	value any
}

func (*document) Close() error { return nil }

func (d *document) ValidatedValue() any { return d.value }

// requestDocument is the document a request's body holds, nil without one.
func requestDocument(r *http.Request) any {
	if body, ok := r.Body.(*document); ok {
		return body.value
	}
	return nil
}

// canonicalBody returns r with its body replaced: by nothing when the
// operation declares none, so no one reads it, otherwise by the document it
// holds.
func canonicalBody(w http.ResponseWriter, r *http.Request, contract routeContract, limit int64) (*http.Request, error) {
	r = r.WithContext(r.Context())
	if contract.body == nil {
		r.Body, r.ContentLength = http.NoBody, 0
		return r, nil
	}
	if r.ContentLength > limit {
		return r, &http.MaxBytesError{Limit: limit}
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	if tooLarge := (*http.MaxBytesError)(nil); errors.As(err, &tooLarge) {
		return r, err
	} else if err != nil {
		return r, errUnreadableBody
	}
	if len(bytes.Trim(raw, " \t\r\n")) == 0 {
		if contract.bodyRequired {
			return r, errMissingBody
		}
		r.Body, r.ContentLength = http.NoBody, 0
		return r, nil
	}
	value, err := parseDocument(raw)
	if err != nil {
		return r, err
	}
	canonical, err := json.Marshal(value)
	if err != nil {
		return r, err
	}
	r.Body, r.ContentLength = &document{Reader: bytes.NewReader(canonical), value: value}, int64(len(canonical))
	return r, nil
}

// parseDocument reads raw as exactly one JSON document, its numbers kept as
// json.Number. Text no store can hold (raw bytes that are not UTF-8, half a
// UTF-16 surrogate pair, NUL) and a member name an object gives twice are
// field errors at their pointers, all of them; anything that is not one JSON
// document is a bodyError.
func parseDocument(raw []byte) (any, error) {
	p := &documentParser{raw: raw, decoder: json.NewDecoder(bytes.NewReader(raw))}
	p.decoder.UseNumber()
	value, err := p.value("", 0)
	if err != nil {
		return nil, err
	}
	if _, err := p.decoder.Token(); err != io.EOF {
		return nil, errSecondDocument
	}
	if len(p.fields) > 0 {
		return nil, control.ValidationError{Fields: sortedFields(p.fields)}
	}
	return value, nil
}

type documentParser struct {
	raw     []byte
	decoder *json.Decoder
	fields  []control.FieldError
}

func (p *documentParser) value(pointer string, depth int) (any, error) {
	if depth > maxDocumentDepth {
		return nil, errNotJSON
	}
	start := p.decoder.InputOffset()
	token, err := p.decoder.Token()
	if err != nil {
		return nil, errNotJSON
	}
	switch token := token.(type) {
	case string:
		p.checkText(pointer, token, p.raw[start:p.decoder.InputOffset()])
		return token, nil
	case json.Delim:
		switch token {
		case '{':
			return p.object(pointer, depth)
		case '[':
			return p.array(pointer, depth)
		}
		return nil, errNotJSON
	}
	return token, nil
}

func (p *documentParser) object(pointer string, depth int) (any, error) {
	object := map[string]any{}
	for p.decoder.More() {
		start := p.decoder.InputOffset()
		token, err := p.decoder.Token()
		if err != nil {
			return nil, errNotJSON
		}
		name, _ := token.(string)
		member := pointer + "/" + jsonPointerEscaper.Replace(name)
		p.checkText(member, name, p.raw[start:p.decoder.InputOffset()])
		if _, given := object[name]; given {
			p.refuse(member, control.FieldInvalid, "is given more than once")
		}
		value, err := p.value(member, depth+1)
		if err != nil {
			return nil, err
		}
		object[name] = value
	}
	if _, err := p.decoder.Token(); err != nil {
		return nil, errNotJSON
	}
	return object, nil
}

func (p *documentParser) array(pointer string, depth int) (any, error) {
	array := []any{}
	for p.decoder.More() {
		value, err := p.value(pointer+"/"+strconv.Itoa(len(array)), depth+1)
		if err != nil {
			return nil, err
		}
		array = append(array, value)
	}
	if _, err := p.decoder.Token(); err != nil {
		return nil, errNotJSON
	}
	return array, nil
}

// checkText refuses a string or member name no store can hold. The decoder
// reads raw bytes that are not UTF-8, and half a surrogate pair, as U+FFFD,
// which the request did not say, so those are found in the raw token.
func (p *documentParser) checkText(pointer string, text string, token []byte) {
	if !control.StorableText(text) || !utf8.Valid(token) || escapesHalfASurrogatePair(token) {
		p.refuse(pointer, control.FieldInvalidFormat, unstorableTextMessage)
	}
}

func (p *documentParser) refuse(pointer string, code string, message string) {
	p.fields = append(p.fields, control.FieldError{Path: pointer, Code: code, Message: message})
}

// escapesHalfASurrogatePair reports whether token, the raw text of a JSON
// string the decoder accepted, escapes one half of a UTF-16 surrogate pair
// without the other.
func escapesHalfASurrogatePair(token []byte) bool {
	for i := 0; i < len(token); i++ {
		if token[i] != '\\' {
			continue
		}
		i++
		if token[i] != 'u' {
			continue
		}
		unit := hexUnit(token[i+1 : i+5])
		i += 4
		if !utf16.IsSurrogate(unit) {
			continue
		}
		if unit >= 0xDC00 || i+6 >= len(token) || token[i+1] != '\\' || token[i+2] != 'u' {
			return true
		}
		if low := hexUnit(token[i+3 : i+7]); low < 0xDC00 || low > 0xDFFF {
			return true
		}
		i += 6
	}
	return false
}

func hexUnit(digits []byte) rune {
	unit, _ := strconv.ParseUint(string(digits), 16, 16)
	return rune(unit)
}

func sortedFields(fields []control.FieldError) []control.FieldError {
	slices.SortStableFunc(fields, func(a, b control.FieldError) int { return strings.Compare(a.Path, b.Path) })
	return slices.CompactFunc(fields, func(a, b control.FieldError) bool { return a == b })
}
