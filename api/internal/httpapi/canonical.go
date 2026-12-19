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
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/go-chi/chi/v5"
	"github.com/ohmyrasp/control-plane/internal/control"
)

// bodyReadTimeout bounds how long a request may take to send its body, so a
// client that trickles one cannot hold its share of inFlightBodyBytes, and a
// connection, for longer. bodyAdmissionWait is how long a request waits for
// that share (inFlightBodyBytes). Tests shorten both.
var (
	bodyReadTimeout   = 30 * time.Second
	bodyAdmissionWait = 5 * time.Second
)

const (
	// inFlightBodyBytes bounds the request bodies the server holds at once,
	// each counted at its declared length or, chunked, at its operation's
	// whole budget. Holding and parsing a body costs a small multiple of its
	// size (the bytes, the decoder's copy, the parsed values), so peak
	// memory for bodies stays a small multiple of this; the measurements are
	// in the commit that set it. A request that waits bodyAdmissionWait for
	// room is answered 429, as a rate limit would.
	inFlightBodyBytes = 16 << 20
	// maxReportedFields and maxReportedPointerBytes bound the failures one
	// refusal lists, and the pointer text that names them: a body within its
	// budget can still break the contract at every value, and its member
	// names can be long. Past either bound the refusal says it lists only
	// some (fields_truncated).
	maxReportedFields       = 100
	maxReportedPointerBytes = 16 << 10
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

// overBudget is a body larger than its operation takes, in bytes, values
// or depth; it answers batch_too_large with its text. Its document is never
// parsed past the bound.
type overBudget string

func (e overBudget) Error() string { return string(e) }

const (
	errTooManyBytes  overBudget = "Request body exceeds the maximum size."
	errTooManyValues overBudget = "Request body holds more JSON values than this operation takes."
	errTooDeep       overBudget = "Request body nests deeper than this operation takes."
)

// errBodiesBusy is a request that found no room among the bodies the server
// holds (inFlightBodyBytes) within bodyAdmissionWait.
var errBodiesBusy = errors.New("the server is holding as many request bodies as it takes")

// canonicalInputs makes the rest of a request canonical once, after its
// caller is authenticated, so every later reader sees the same request. A
// path parameter no store can hold (control.StorableText) names nothing:
// 404. A body is read only when the operation declares one, within its
// budget, as exactly one JSON document, which then replaces it. Console
// requests are then validated against the operation's contract; agent
// requests keep their frozen contract and are not. Every member that fails
// is reported, whichever check it fails (fieldReport); only a body that is
// not one JSON document, or is over its budget, is refused at once.
func (s *Server) canonicalInputs(contract routeContract, budget bodyBudget, validate bool) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if route := chi.RouteContext(r.Context()); route != nil && !allStorable(route.URLParams.Values) {
				s.writeError(w, control.ErrNotFound)
				return
			}
			report := newFieldReport()
			query := r.URL.Query()
			storableQuery(contract.parameters, query, report)
			r, release, err := s.canonicalBody(w, r, contract, budget, report)
			defer release()
			if err != nil {
				s.writeRequestError(w, r, err)
				return
			}
			if validate {
				if err := validateRequest(r, contract, query, report); err != nil {
					s.writeError(w, err)
					return
				}
			}
			if err := report.err(); err != nil {
				s.writeRequestError(w, r, err)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func allStorable(values []string) bool {
	return !slices.ContainsFunc(values, func(value string) bool { return !control.StorableText(value) })
}

// storableQuery reports each declared query parameter that holds text no
// store can hold, at /<name>.
func storableQuery(parameters openapi3.Parameters, query url.Values, report *fieldReport) {
	for _, parameter := range parameters {
		if parameter.Value.In == openapi3.ParameterInQuery && !allStorable(query[parameter.Value.Name]) {
			report.add(parameterPointer(parameter.Value.Name), control.FieldInvalidFormat, unstorableTextMessage)
		}
	}
}

func parameterPointer(name string) string {
	return "/" + jsonPointerEscaper.Replace(name)
}

// fieldReport gathers the members a request breaks its contract at: one
// failure per member, whichever check finds it first, in the order the
// edge checks (stored text, then the contract's parameters and body). When
// one check finds a member broken several ways, the most basic is kept:
// missing, then the wrong type, too long or short, out of range, the wrong
// format, otherwise invalid, then not allowed. It lists at most
// maxReportedFields members and maxReportedPointerBytes of pointer text,
// and says so when it lists only some.
type fieldReport struct {
	fields       []control.FieldError
	stage        []int
	at           map[string]int
	current      int
	pointerBytes int
	truncated    bool
}

func newFieldReport() *fieldReport {
	return &fieldReport{at: map[string]int{}}
}

// nextCheck starts the next check: a member it finds is kept only if no
// earlier check found that member.
func (r *fieldReport) nextCheck() { r.current++ }

// room reports whether a failure whose pointer is pointerLength bytes long
// would be listed, so a caller renders a pointer only when it will be.
func (r *fieldReport) room(pointerLength int) bool {
	if len(r.fields) == maxReportedFields || r.pointerBytes+pointerLength > maxReportedPointerBytes {
		r.truncated = true
		return false
	}
	return true
}

func (r *fieldReport) add(pointer string, code string, message string) {
	if i, found := r.at[pointer]; found {
		if r.stage[i] == r.current && codePrecedence(code) < codePrecedence(r.fields[i].Code) {
			r.fields[i].Code, r.fields[i].Message = code, message
		}
		return
	}
	if !r.room(len(pointer)) {
		return
	}
	r.at[pointer] = len(r.fields)
	r.fields = append(r.fields, control.FieldError{Path: pointer, Code: code, Message: message})
	r.stage = append(r.stage, r.current)
	r.pointerBytes += len(pointer)
}

// err is the refusal the report makes, nil when nothing failed. Its members
// are sorted by pointer.
func (r *fieldReport) err() error {
	if len(r.fields) == 0 {
		return nil
	}
	fields := slices.Clone(r.fields)
	slices.SortStableFunc(fields, func(a, b control.FieldError) int { return strings.Compare(a.Path, b.Path) })
	return control.ValidationError{Fields: fields, Truncated: r.truncated}
}

var fieldCodePrecedence = []string{
	control.FieldRequired, control.FieldInvalidType, control.FieldTooLong, control.FieldTooShort,
	control.FieldOutOfRange, control.FieldInvalidFormat, control.FieldInvalid, control.FieldNotAllowed,
}

func codePrecedence(code string) int {
	if i := slices.Index(fieldCodePrecedence, code); i >= 0 {
		return i
	}
	return len(fieldCodePrecedence)
}

// document is a request body the edge has read whole and parsed as exactly
// one JSON document. The generated binder binds the parsed document itself
// (runtime.BindJSONBody binds a body's ValidatedValue), so the handler
// receives exactly what the edge checked and validated, member names
// matched exactly.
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
// holds, read within budget. Text no store can hold is reported to report.
// While the body is held, until release, it counts against
// inFlightBodyBytes.
func (s *Server) canonicalBody(w http.ResponseWriter, r *http.Request, contract routeContract, budget bodyBudget, report *fieldReport) (*http.Request, func(), error) {
	r = r.WithContext(r.Context())
	release := func() {}
	if contract.body == nil {
		r.Body, r.ContentLength = http.NoBody, 0
		return r, release, nil
	}
	if r.ContentLength > budget.bytes {
		return r, release, errTooManyBytes
	}
	weight := budget.bytes
	if r.ContentLength >= 0 {
		weight = r.ContentLength
	}
	admission, cancel := context.WithTimeout(r.Context(), bodyAdmissionWait)
	defer cancel()
	if err := s.bodies.Acquire(admission, weight); err != nil {
		return r, release, errBodiesBusy
	}
	release = func() { s.bodies.Release(weight) }
	// A server or connection that cannot take a deadline is read without.
	// The deadline stays when the read fails, so the server's own attempt
	// to drain the rest of the body after the answer fails too.
	controller := http.NewResponseController(w)
	_ = controller.SetReadDeadline(time.Now().Add(bodyReadTimeout))
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, budget.bytes))
	if tooLarge := (*http.MaxBytesError)(nil); errors.As(err, &tooLarge) {
		return r, release, errTooManyBytes
	} else if err != nil {
		return r, release, errUnreadableBody
	}
	_ = controller.SetReadDeadline(time.Time{})
	if len(bytes.Trim(raw, " \t\r\n")) == 0 {
		if contract.bodyRequired {
			return r, release, errMissingBody
		}
		r.Body, r.ContentLength = http.NoBody, 0
		return r, release, nil
	}
	value, err := parseDocument(raw, budget, report)
	if err != nil {
		return r, release, err
	}
	r.Body, r.ContentLength = &document{Reader: bytes.NewReader(raw), value: value}, int64(len(raw))
	return r, release, nil
}

// parseDocument reads raw as exactly one JSON document within budget, its
// numbers kept as json.Number. Text no store can hold (raw bytes that are
// not UTF-8, half a UTF-16 surrogate pair, NUL) and a member name an object
// gives twice are reported at their pointers. Anything that is not one JSON
// document is a bodyError, and a document over budget an overBudget, found
// before the rest is parsed.
func parseDocument(raw []byte, budget bodyBudget, report *fieldReport) (any, error) {
	p := &documentParser{raw: raw, decoder: json.NewDecoder(bytes.NewReader(raw)), budget: budget, report: report}
	p.decoder.UseNumber()
	value, err := p.value()
	if err != nil {
		return nil, err
	}
	if _, err := p.decoder.Token(); err != io.EOF {
		return nil, errSecondDocument
	}
	return value, nil
}

type documentParser struct {
	raw     []byte
	decoder *json.Decoder
	budget  bodyBudget
	values  int
	// path is the way from the document to the value being parsed. Its
	// pointer is rendered only for a failure the report will list.
	path   []pathStep
	report *fieldReport
}

// pathStep is a member's escaped name, or an item's index.
type pathStep struct {
	name  string
	index int
}

func (step pathStep) String() string {
	if step.index >= 0 {
		return strconv.Itoa(step.index)
	}
	return step.name
}

func (p *documentParser) value() (any, error) {
	p.values++
	if p.values > p.budget.values {
		return nil, errTooManyValues
	}
	if len(p.path) > p.budget.depth {
		return nil, errTooDeep
	}
	start := p.decoder.InputOffset()
	token, err := p.decoder.Token()
	if err != nil {
		return nil, errNotJSON
	}
	switch token := token.(type) {
	case string:
		p.checkText(token, p.raw[start:p.decoder.InputOffset()])
		return token, nil
	case json.Delim:
		switch token {
		case '{':
			return p.object()
		case '[':
			return p.array()
		}
		return nil, errNotJSON
	}
	return token, nil
}

func (p *documentParser) object() (any, error) {
	object := map[string]any{}
	for p.decoder.More() {
		start := p.decoder.InputOffset()
		token, err := p.decoder.Token()
		if err != nil {
			return nil, errNotJSON
		}
		name, _ := token.(string)
		p.path = append(p.path, pathStep{name: jsonPointerEscaper.Replace(name), index: -1})
		p.checkText(name, p.raw[start:p.decoder.InputOffset()])
		if _, given := object[name]; given {
			p.refuse(control.FieldInvalid, "is given more than once")
		}
		value, err := p.value()
		if err != nil {
			return nil, err
		}
		object[name] = value
		p.path = p.path[:len(p.path)-1]
	}
	if _, err := p.decoder.Token(); err != nil {
		return nil, errNotJSON
	}
	return object, nil
}

func (p *documentParser) array() (any, error) {
	array := []any{}
	for p.decoder.More() {
		p.path = append(p.path, pathStep{index: len(array)})
		value, err := p.value()
		if err != nil {
			return nil, err
		}
		array = append(array, value)
		p.path = p.path[:len(p.path)-1]
	}
	if _, err := p.decoder.Token(); err != nil {
		return nil, errNotJSON
	}
	return array, nil
}

// checkText refuses a string or member name no store can hold. The decoder
// reads raw bytes that are not UTF-8, and half a surrogate pair, as U+FFFD,
// which the request did not say, so those are found in the raw token.
func (p *documentParser) checkText(text string, token []byte) {
	if !control.StorableText(text) || !utf8.Valid(token) || escapesHalfASurrogatePair(token) {
		p.refuse(control.FieldInvalidFormat, unstorableTextMessage)
	}
}

// refuse reports the value being parsed, rendering its pointer only when
// the report will list it.
func (p *documentParser) refuse(code string, message string) {
	length := 0
	for _, step := range p.path {
		length += 1 + len(step.name)
		if step.index >= 0 {
			length += len(strconv.Itoa(step.index))
		}
	}
	if !p.report.room(length) {
		return
	}
	var pointer strings.Builder
	pointer.Grow(length)
	for _, step := range p.path {
		pointer.WriteByte('/')
		pointer.WriteString(step.String())
	}
	p.report.add(pointer.String(), code, message)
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
