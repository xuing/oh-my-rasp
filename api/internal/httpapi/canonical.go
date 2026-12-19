package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"mime"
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
// that share. Tests change both.
var (
	bodyReadTimeout   = 30 * time.Second
	bodyAdmissionWait = 5 * time.Second
)

const (
	// inFlightBodyBytes bounds the requests with a body the server holds at
	// once: each body counted at its declared length or, chunked, at its
	// operation's whole budget, and each request at requestOverhead more.
	// Holding and parsing a body costs a small multiple of its size (the
	// bytes, the decoder's copy, the parsed values), so peak memory for
	// bodies stays a small multiple of this; the measurements are in the
	// commit that set it. A request that waits bodyAdmissionWait for room,
	// or finds maxBodyWaiters already waiting, is answered 429, as a rate
	// limit would.
	inFlightBodyBytes = 16 << 20
	// requestOverhead is what holding a request costs apart from its body.
	// A request held reading its body measured 24 KiB: 16 KiB of heap (the
	// connection's read and write buffers, the request with its header
	// map, URL, context and deadline timer) and 8.5 KiB of goroutine stack.
	// Parsing its body and the principal it authenticated as add to that,
	// so a request is charged 32 KiB, and a body of two bytes costs what a
	// request costs.
	requestOverhead = 32 << 10
	// maxBodyWaiters bounds the requests waiting for room. A waiter holds
	// its request but no body, so the waiters hold at most what as many
	// requests admitted with empty bodies would.
	maxBodyWaiters = inFlightBodyBytes / requestOverhead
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
// the generated binder alike, through chi.URLParam or Request.PathValue,
// each path parameter as the binder binds it.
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
		// chi also hands its parameters, as matched, to Request.PathValue.
		for i, key := range unescaped.Keys {
			r.SetPathValue(key, unescaped.Values[i])
		}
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

// errBindingFallback is a console document the binder could not bind:
// the edge validated it, so the contract and the bound type disagree, a
// server fault. The binder would otherwise decode the body a second time,
// without the edge's checks.
var errBindingFallback = errors.New("the binder could not bind a validated document")

// errNotJSONMediaType is a body not declared application/json.
var errNotJSONMediaType = errors.New("the request body is not declared application/json")

// errBodiesBusy is a request that found no room among the bodies the server
// holds (inFlightBodyBytes) within bodyAdmissionWait, or found
// maxBodyWaiters already waiting for it.
var errBodiesBusy = errors.New("the server is holding as many request bodies as it takes")

// canonicalInputs makes the rest of a request canonical once, after its
// caller is authenticated, so every later reader sees the same request. A
// path parameter no store can hold (control.StorableText) names nothing:
// 404. The query becomes the declared values the edge read
// (canonicalQuery), and a declared header must be given once; a request
// these refuse is answered before its body is admitted or read. A body is
// read only when the operation declares one, with room for it among the
// bodies held (holdBody), within its budget, as exactly one JSON document,
// which then replaces it. Console requests are then validated against the
// operation's contract; agent requests keep their frozen contract and are
// not. Every member that fails is reported, whichever check it fails
// (fieldReport); only a body that is not one JSON document, or is over its
// budget, is refused at once.
func (s *Server) canonicalInputs(contract routeContract, budget bodyBudget, validate bool) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if route := chi.RouteContext(r.Context()); route != nil && !allStorable(route.URLParams.Values) {
				s.writeError(w, control.ErrNotFound)
				return
			}
			report := newFieldReport()
			r, query := canonicalQuery(r, contract.parameters, report)
			// A declared header is a scalar, given once, as the binder
			// requires; the caller has authenticated with its first value.
			for _, parameter := range contract.parameters {
				if name := parameter.Value.Name; parameter.Value.In == openapi3.ParameterInHeader && len(r.Header.Values(name)) > 1 {
					report.add(checkDocument, pointerText(parameterPointer(name)), control.FieldInvalid, "must be given once")
				}
			}
			serve := func() {
				r, err := canonicalBody(w, r, contract, budget, validate, report)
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
			}
			if contract.body == nil {
				serve()
				return
			}
			// A request its parameters refuse is answered before its body
			// is admitted or read, as the binder answers them.
			if err := report.err(); err != nil {
				s.writeError(w, err)
				return
			}
			if err := s.holdBody(r, budget, serve); err != nil {
				s.writeRequestError(w, r, err)
			}
		})
	}
}

func allStorable(values []string) bool {
	return !slices.ContainsFunc(values, func(value string) bool { return !control.StorableText(value) })
}

// canonicalQuery reads the query parameters r's operation declares from
// its query as sent, and returns r with them as its whole query, on a copy
// of its URL, so the validator and the binder read the same values: Go's
// own reader, which the binder uses, reads nothing of a query of more than
// 10,000 pairs, and no parameter the operation does not declare reaches
// it. Reported at /<name>: a parameter given more than once, unless it is
// an exploded array (the validator would check the first value that is not
// empty, and the binder bind the first), and an exploded array given more
// values than it declares; a value not percent-encoded correctly or
// holding a semicolon (Go's reader drops it without a word, as if it were
// not given); and text no store can hold. A parameter's values are kept
// only up to the first one past what it takes, so a query costs what its
// operation declares, not what the client sends.
func canonicalQuery(r *http.Request, parameters openapi3.Parameters, report *fieldReport) (*http.Request, url.Values) {
	takes := map[string]int{}
	for _, parameter := range parameters {
		if parameter.Value.In != openapi3.ParameterInQuery {
			continue
		}
		takes[parameter.Value.Name] = 1
		schema := parameter.Value.Schema.Value
		if schema.Type.Is(openapi3.TypeArray) && (parameter.Value.Explode == nil || *parameter.Value.Explode) {
			takes[parameter.Value.Name] = math.MaxInt - 1
			if limit, declared := schemasOf(schema).maxItems(); declared {
				takes[parameter.Value.Name] = int(limit)
			}
		}
	}
	query, given := url.Values{}, map[string]int{}
	for pair := range strings.SplitSeq(r.URL.RawQuery, "&") {
		rawName, rawValue, _ := strings.Cut(pair, "=")
		name, err := url.QueryUnescape(rawName)
		if err != nil || takes[name] == 0 || given[name] > takes[name] {
			continue
		}
		given[name]++
		value, err := url.QueryUnescape(rawValue)
		if err != nil || strings.Contains(rawValue, ";") {
			report.add(checkDocument, pointerText(parameterPointer(name)), control.FieldInvalidFormat, "must be correctly percent-encoded")
			continue
		}
		query[name] = append(query[name], value)
	}
	for name, times := range given {
		switch {
		case takes[name] == 1 && times > 1:
			report.add(checkDocument, pointerText(parameterPointer(name)), control.FieldInvalid, "must be given once")
		case times > takes[name]:
			report.add(checkSize, pointerText(parameterPointer(name)), control.FieldTooLong, "must have at most "+count(uint64(takes[name]), "item"))
		}
		if !allStorable(query[name]) {
			report.add(checkDocument, pointerText(parameterPointer(name)), control.FieldInvalidFormat, unstorableTextMessage)
		}
	}
	canonical := *r.URL
	canonical.RawQuery = query.Encode()
	r = r.WithContext(r.Context())
	r.URL = &canonical
	return r, query
}

func parameterPointer(name string) string {
	return "/" + jsonPointerEscaper.Replace(name)
}

// fieldReport gathers the members a request breaks its contract at: one
// failure per member, from the earliest check (in check's order) that finds
// it. When one check finds a member broken several ways, the most basic is
// kept: missing, then the wrong type, too long or short, out of range, the
// wrong format, otherwise invalid, then not allowed. It lists at most
// maxReportedFields members and maxReportedPointerBytes of pointer text,
// and says so when a failing member is not listed. That a member failed
// is kept apart from the list, so a request whose failures are none of them
// listed is refused all the same.
type fieldReport struct {
	fields []control.FieldError
	// checks holds the check that found each listed member.
	checks []check
	// at finds a listed member by its pointer, sizes counts the listed
	// pointers of each length.
	at           map[string]int
	sizes        map[int]int
	pointerBytes int
	failed       bool
	truncated    bool
	// written is where a pointer is written out to be compared.
	written []byte
}

func newFieldReport() *fieldReport {
	return &fieldReport{at: map[string]int{}, sizes: map[int]int{}}
}

// check is one of the edge's checks of a request. A member several checks
// find broken is reported by the one first in this order, whichever of them
// ran first: the size check runs as a body is parsed, between failures of
// its text.
type check int

const (
	// checkDocument reads what the request says: text no store can hold,
	// a member given twice, a query parameter misread or given twice.
	checkDocument check = iota
	// checkSize holds each collection and string to the size its contract
	// declares (schemaSet).
	checkSize
	// checkNumber finds numbers no bound type holds (canonicalNumbers).
	checkNumber
	// checkContract is the rest of the contract (validateRequest).
	checkContract
)

// add reports that the member at failed check with code. Its pointer is
// written out only when it may be listed or may name a listed member: a
// document within its budget can fail at every value under one long
// member name.
func (r *fieldReport) add(by check, at pointer, code string, message string) {
	r.failed = true
	size := at.size()
	full := len(r.fields) == maxReportedFields || r.pointerBytes+size > maxReportedPointerBytes
	if full && r.sizes[size] == 0 {
		r.truncated = true
		return
	}
	r.written = at.appendTo(r.written[:0])
	if i, listed := r.at[string(r.written)]; listed {
		switch {
		case by < r.checks[i]:
			r.fields[i].Code, r.fields[i].Message, r.checks[i] = code, message, by
		case by == r.checks[i] && codePrecedence(code) < codePrecedence(r.fields[i].Code):
			r.fields[i].Code, r.fields[i].Message = code, message
		}
		return
	}
	if full {
		r.truncated = true
		return
	}
	pointer := string(r.written)
	r.at[pointer] = len(r.fields)
	r.sizes[size]++
	r.fields = append(r.fields, control.FieldError{Path: pointer, Code: code, Message: message})
	r.checks = append(r.checks, by)
	r.pointerBytes += size
}

// reportMark is how much a report listed, and whether it said it lists
// only some, at one point of a check.
type reportMark struct {
	listed    int
	truncated bool
}

func (r *fieldReport) mark() reportMark {
	return reportMark{listed: len(r.fields), truncated: r.truncated}
}

// withdraw forgets the members listed since mark: a collection refused
// whole is one failure, not one per value inside it. A document is checked
// in order, so they are all inside it.
func (r *fieldReport) withdraw(since reportMark) {
	for _, field := range r.fields[since.listed:] {
		delete(r.at, field.Path)
		if r.sizes[len(field.Path)]--; r.sizes[len(field.Path)] == 0 {
			delete(r.sizes, len(field.Path))
		}
		r.pointerBytes -= len(field.Path)
	}
	r.fields, r.checks, r.truncated = r.fields[:since.listed], r.checks[:since.listed], since.truncated
}

// err is the refusal the report makes, nil when nothing failed. Its members
// are sorted by pointer.
func (r *fieldReport) err() error {
	if !r.failed {
		return nil
	}
	fields := slices.Clone(r.fields)
	slices.SortStableFunc(fields, func(a, b control.FieldError) int { return strings.Compare(a.Path, b.Path) })
	return control.ValidationError{Fields: fields, Truncated: r.truncated}
}

// pointer is the JSON pointer of a member that failed, as its parts: it is
// written out only when a refusal may list it.
type pointer interface {
	// size is the length of the pointer written out.
	size() int
	appendTo(written []byte) []byte
}

// pointerText is a pointer written out.
type pointerText string

func (p pointerText) size() int                      { return len(p) }
func (p pointerText) appendTo(written []byte) []byte { return append(written, p...) }

// valuePath is the way from a document to one of its values: each step the
// name of a member, as given, or the index of an item.
type valuePath []pathStep

type pathStep struct {
	name  string
	index int // -1 for a member
}

func (p valuePath) size() int {
	size := 0
	for _, step := range p {
		size++
		if step.index < 0 {
			size += escapedSize(step.name)
			continue
		}
		for n := step.index; ; n /= 10 {
			size++
			if n < 10 {
				break
			}
		}
	}
	return size
}

func (p valuePath) appendTo(written []byte) []byte {
	for _, step := range p {
		written = append(written, '/')
		if step.index >= 0 {
			written = strconv.AppendInt(written, int64(step.index), 10)
		} else {
			written = appendEscaped(written, step.name)
		}
	}
	return written
}

// schemaPointer is a pointer under base, a pointer written out, and its
// tokens as given, not yet escaped.
type schemaPointer struct {
	base  string
	parts []string
}

func (t schemaPointer) size() int {
	size := len(t.base)
	for _, part := range t.parts {
		size += 1 + escapedSize(part)
	}
	return size
}

func (t schemaPointer) appendTo(written []byte) []byte {
	written = append(written, t.base...)
	for _, part := range t.parts {
		written = appendEscaped(append(written, '/'), part)
	}
	return written
}

// escapedSize is the length of a pointer token once ~ and / are escaped.
func escapedSize(token string) int {
	return len(token) + strings.Count(token, "~") + strings.Count(token, "/")
}

func appendEscaped(written []byte, token string) []byte {
	for i := range len(token) {
		switch token[i] {
		case '~':
			written = append(written, "~0"...)
		case '/':
			written = append(written, "~1"...)
		default:
			written = append(written, token[i])
		}
	}
	return written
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
// matched exactly. A console document has no bytes: should the binder fail
// to bind its value, reading it fails with errBindingFallback rather than
// decode it again. An agent document keeps its bytes, which the binder
// decodes when a value does not fit, for the type errors the frozen agent
// contract answers with.
type document struct {
	value any
	raw   *bytes.Reader
}

func (d *document) Read(p []byte) (int, error) {
	if d.raw == nil {
		return 0, errBindingFallback
	}
	return d.raw.Read(p)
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

// holdBody serves r holding room among the requests with a body the server
// holds (inFlightBodyBytes) for r's body and request: its declared length
// or, chunked, its operation's whole budget, and requestOverhead. The room
// is given back when serve returns, or panics. Only a body declared JSON
// and within its budget waits for room, as one of at most maxBodyWaiters,
// for at most bodyAdmissionWait.
func (s *Server) holdBody(r *http.Request, budget bodyBudget, serve func()) error {
	// A body is read only as the JSON it is declared to be, declared once;
	// a request without one (no length declared, or none) needs no
	// declaration.
	if declared := r.Header.Values("Content-Type"); r.ContentLength != 0 && (len(declared) != 1 || !declaresJSON(declared[0])) {
		return errNotJSONMediaType
	}
	if r.ContentLength > budget.bytes {
		return errTooManyBytes
	}
	weight := budget.bytes
	if r.ContentLength >= 0 {
		weight = r.ContentLength
	}
	weight += requestOverhead
	if !s.bodies.TryAcquire(weight) {
		if err := s.waitForRoom(r.Context(), weight); err != nil {
			return err
		}
	}
	defer s.bodies.Release(weight)
	serve()
	return nil
}

// waitForRoom takes weight of the room among the bodies held once it is
// free, unless maxBodyWaiters are waiting already or it is not free within
// bodyAdmissionWait.
func (s *Server) waitForRoom(ctx context.Context, weight int64) error {
	select {
	case s.bodyWaiters <- struct{}{}:
		defer func() { <-s.bodyWaiters }()
	default:
		return errBodiesBusy
	}
	ctx, cancel := context.WithTimeout(ctx, bodyAdmissionWait)
	defer cancel()
	if err := s.bodies.Acquire(ctx, weight); err != nil {
		return errBodiesBusy
	}
	return nil
}

// canonicalBody returns r with its body replaced: by nothing when the
// operation declares none, so no one reads it, otherwise by the document it
// holds, read within budget. Text no store can hold is reported to report;
// so, when the console contract applies (validate), is a number no bound
// type can hold, and its integers are written as integers (canonicalNumbers).
func canonicalBody(w http.ResponseWriter, r *http.Request, contract routeContract, budget bodyBudget, validate bool, report *fieldReport) (*http.Request, error) {
	r = r.WithContext(r.Context())
	if contract.body == nil {
		r.Body, r.ContentLength = http.NoBody, 0
		return r, nil
	}
	// A server or connection that cannot take a deadline is read without.
	// The deadline stays when the read fails, so the server's own attempt
	// to drain the rest of the body after the answer fails too.
	controller := http.NewResponseController(w)
	_ = controller.SetReadDeadline(time.Now().Add(bodyReadTimeout))
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, budget.bytes))
	if tooLarge := (*http.MaxBytesError)(nil); errors.As(err, &tooLarge) {
		return r, errTooManyBytes
	} else if err != nil {
		return r, errUnreadableBody
	}
	_ = controller.SetReadDeadline(time.Time{})
	if len(bytes.Trim(raw, " \t\r\n")) == 0 {
		if contract.bodyRequired {
			return r, errMissingBody
		}
		r.Body, r.ContentLength = http.NoBody, 0
		return r, nil
	}
	var schema *openapi3.Schema
	if validate {
		schema = contract.body
	}
	value, err := parseDocument(raw, budget, schema, report)
	if err != nil {
		return r, err
	}
	body := &document{value: value}
	if validate {
		body.value = canonicalNumbers(value, contract.body, report)
	} else {
		body.raw = bytes.NewReader(raw)
	}
	r.Body, r.ContentLength = body, int64(len(raw))
	return r, nil
}

// canonicalNumbers writes each number of value that schema types an
// integer as exact integer text when it is one ("1.0" and "1e0" as "1"):
// the schema engine takes either as the integer 1, but the binder binds an
// integer from its text and would refuse them. It reports, at its pointer,
// each number the binder could not bind: one typed an integer that is not
// one or is beyond int64, and one typed a number, or bound to any, that is
// beyond float64 (the binder reads a number bound to any as a float64).
// value is changed in place and returned.
func canonicalNumbers(value any, schema *openapi3.Schema, report *fieldReport) any {
	walk := numberWalk{report: report}
	return walk.visit(value, schemasOf(schema))
}

type numberWalk struct {
	path   valuePath
	report *fieldReport
}

func (n *numberWalk) visit(value any, schemas schemaSet) any {
	if schemas.bindsAny() {
		n.visitAny(value)
		return value
	}
	switch value := value.(type) {
	case json.Number:
		switch {
		case schemas.declare(openapi3.TypeInteger):
			integer, ok := exactInteger(string(value))
			switch {
			case ok:
				return integer
			case integer == "":
				n.refuse(control.FieldOutOfRange, fmt.Sprintf("must be between %d and %d", math.MinInt64, math.MaxInt64))
			default:
				// The engine reads a number as a double, in which 1e-400
				// is the integer 0; the text says otherwise.
				n.refuse(control.FieldInvalidType, "must be an integer")
			}
		case schemas.declare(openapi3.TypeNumber):
			n.checkDouble(value)
		}
	case map[string]any:
		for name, member := range value {
			n.path = append(n.path, pathStep{name: name, index: -1})
			if described := schemas.member(name); len(described) > 0 {
				value[name] = n.visit(member, described)
			} else if schemas.takeAnyMember() {
				n.visitAny(member)
			}
			n.path = n.path[:len(n.path)-1]
		}
	case []any:
		items := schemas.items()
		for i, item := range value {
			n.path = append(n.path, pathStep{index: i})
			value[i] = n.visit(item, items)
			n.path = n.path[:len(n.path)-1]
		}
	}
	return value
}

// visitAny checks a value bound to any, whose numbers, at any depth, the
// binder reads as float64.
func (n *numberWalk) visitAny(value any) {
	switch value := value.(type) {
	case json.Number:
		n.checkDouble(value)
	case map[string]any:
		for name, member := range value {
			n.path = append(n.path, pathStep{name: name, index: -1})
			n.visitAny(member)
			n.path = n.path[:len(n.path)-1]
		}
	case []any:
		for i, item := range value {
			n.path = append(n.path, pathStep{index: i})
			n.visitAny(item)
			n.path = n.path[:len(n.path)-1]
		}
	}
}

// checkDouble refuses a number no float64 holds: one beyond its range. One
// nearer zero than its least is held as 0.
func (n *numberWalk) checkDouble(number json.Number) {
	if _, err := number.Float64(); err != nil {
		n.refuse(control.FieldOutOfRange, fmt.Sprintf("must be between %g and %g", -math.MaxFloat64, math.MaxFloat64))
	}
}

func (n *numberWalk) refuse(code string, message string) {
	n.report.add(checkNumber, n.path, code, message)
}

// exactInteger is the exact integer text of the JSON number text when it is
// an integer int64 holds. It returns ok false with the text when the number
// is not an integer, and with "" when it is one int64 cannot hold. It reads
// the text's digits, never computing a power of its exponent, so an
// exponent of a billion costs nothing.
func exactInteger(text string) (integer json.Number, ok bool) {
	mantissa, exponentText, _ := strings.Cut(strings.ToLower(text), "e")
	negative := strings.HasPrefix(mantissa, "-")
	whole, fraction, _ := strings.Cut(strings.TrimPrefix(mantissa, "-"), ".")
	digits := strings.TrimLeft(whole+fraction, "0")
	trimmed := strings.TrimRight(digits, "0")
	if trimmed == "" {
		return "0", true
	}
	// The number is trimmed × 10^shift. The mantissa moves its digits by
	// fewer places than it is long, so an exponent beyond that and the 19
	// digits of an int64 decides alone, before any arithmetic can overflow.
	reach := int64(len(mantissa) + 19)
	exponent := int64(0)
	if exponentText != "" {
		var err error
		if exponent, err = strconv.ParseInt(exponentText, 10, 64); err != nil {
			exponent = reach + 1
			if strings.HasPrefix(exponentText, "-") {
				exponent = -exponent
			}
		}
	}
	switch {
	case exponent > reach:
		return "", false
	case exponent < -reach:
		return json.Number(text), false
	}
	shift := int(exponent) - len(fraction) + len(digits) - len(trimmed)
	switch {
	case shift < 0:
		return json.Number(text), false
	case len(trimmed)+shift > 19:
		return "", false
	}
	exact := trimmed + strings.Repeat("0", shift)
	if negative {
		exact = "-" + exact
	}
	if _, err := strconv.ParseInt(exact, 10, 64); err != nil {
		return "", false
	}
	return json.Number(exact), true
}

// declaresJSON reports whether contentType declares JSON text in UTF-8, the
// only encoding RFC 8259 allows between systems: application/json, with no
// charset or charset utf-8.
func declaresJSON(contentType string) bool {
	mediaType, parameters, err := mime.ParseMediaType(contentType)
	if err != nil || mediaType != "application/json" {
		return false
	}
	charset, given := parameters["charset"]
	return !given || strings.EqualFold(charset, "utf-8")
}

// parseDocument reads raw as exactly one JSON document within budget, its
// numbers kept as json.Number. Text no store can hold (raw bytes that are
// not UTF-8, half a UTF-16 surrogate pair, NUL) and a member name an object
// gives twice are reported at their pointers; so, under schema, is a
// collection or string past the size its contract declares (schemaSet).
// Anything that is not one JSON document is a bodyError, and a document
// over budget an overBudget, found before the rest is parsed.
func parseDocument(raw []byte, budget bodyBudget, schema *openapi3.Schema, report *fieldReport) (any, error) {
	p := &documentParser{raw: raw, decoder: json.NewDecoder(bytes.NewReader(raw)), budget: budget, report: report}
	p.decoder.UseNumber()
	value, err := p.value(schemasOf(schema))
	if err != nil {
		return nil, err
	}
	if _, err := p.decoder.Token(); err != io.EOF {
		return nil, errSecondDocument
	}
	return value, nil
}

// schemaSet is the schemas a value of a console request must match, allOf
// parts included: each size they declare bounds the value, and its
// members' and items' schemas are found in them. The parser holds a value
// to its sizes before the schema engine sees it, so the engine's work on a
// body is bounded by the sizes the contract declares
// (TestEveryConsoleRequestCollectionDeclaresItsSize), not by how much a
// body within its budget can hold. A value no schema describes has none.
type schemaSet []*openapi3.Schema

func schemasOf(schema *openapi3.Schema) schemaSet {
	return schemaSet(nil).with(schema)
}

func (l schemaSet) with(schema *openapi3.Schema) schemaSet {
	if schema == nil {
		return l
	}
	l = append(l, schema)
	for _, part := range schema.AllOf {
		l = l.with(part.Value)
	}
	return l
}

func (l schemaSet) member(name string) schemaSet {
	var member schemaSet
	for _, schema := range l {
		if property := schema.Properties[name]; property != nil {
			member = member.with(property.Value)
		} else if additional := schema.AdditionalProperties.Schema; additional != nil {
			member = member.with(additional.Value)
		}
	}
	return member
}

func (l schemaSet) items() schemaSet {
	var items schemaSet
	for _, schema := range l {
		if schema.Items != nil {
			items = items.with(schema.Items.Value)
		}
	}
	return items
}

// declare reports whether one of the schemas types the value as kind.
func (l schemaSet) declare(kind string) bool {
	return slices.ContainsFunc(l, func(schema *openapi3.Schema) bool { return schema.Type.Is(kind) })
}

// bindsAny reports whether the schemas say nothing of the value's shape,
// so the binder binds it to any.
func (l schemaSet) bindsAny() bool {
	return len(l) > 0 && !slices.ContainsFunc(l, func(schema *openapi3.Schema) bool {
		return !schema.Type.IsEmpty() || len(schema.Properties) > 0 || schema.Items != nil || schema.AdditionalProperties.Schema != nil || len(schema.AllOf) > 0
	})
}

// takeAnyMember reports whether one of the schemas takes members it does
// not describe (additionalProperties: true), which the binder binds to any.
func (l schemaSet) takeAnyMember() bool {
	return slices.ContainsFunc(l, func(schema *openapi3.Schema) bool {
		return schema.AdditionalProperties.Has != nil && *schema.AdditionalProperties.Has
	})
}

func (l schemaSet) maxLength() (uint64, bool) {
	return l.least(func(schema *openapi3.Schema) *uint64 { return schema.MaxLength })
}

func (l schemaSet) maxItems() (uint64, bool) {
	return l.least(func(schema *openapi3.Schema) *uint64 { return schema.MaxItems })
}

func (l schemaSet) maxProperties() (uint64, bool) {
	return l.least(func(schema *openapi3.Schema) *uint64 { return schema.MaxProps })
}

// least is the smallest of the sizes the schemas declare, and whether any
// declares one.
func (l schemaSet) least(size func(*openapi3.Schema) *uint64) (limit uint64, declared bool) {
	for _, schema := range l {
		if bound := size(schema); bound != nil && (!declared || *bound < limit) {
			limit, declared = *bound, true
		}
	}
	return limit, declared
}

type documentParser struct {
	raw     []byte
	decoder *json.Decoder
	budget  bodyBudget
	values  int
	// path is the way from the document to the value being parsed.
	path   valuePath
	report *fieldReport
}

// count counts a value at depth (the document's own members are at depth
// 1) against the budget.
func (p *documentParser) count(depth int) error {
	p.values++
	if p.values > p.budget.values {
		return errTooManyValues
	}
	if depth > p.budget.depth {
		return errTooDeep
	}
	return nil
}

func (p *documentParser) value(schemas schemaSet) (any, error) {
	if err := p.count(len(p.path)); err != nil {
		return nil, err
	}
	start := p.decoder.InputOffset()
	token, err := p.decoder.Token()
	if err != nil {
		return nil, errNotJSON
	}
	switch token := token.(type) {
	case string:
		p.checkText(token, p.raw[start:p.decoder.InputOffset()])
		if limit, declared := schemas.maxLength(); declared && uint64(utf8.RuneCountInString(token)) > limit {
			p.refuse(checkSize, control.FieldTooLong, "must be at most "+count(limit, "character"))
			return nil, nil
		}
		return token, nil
	case json.Delim:
		switch token {
		case '{':
			return p.object(schemas)
		case '[':
			return p.array(schemas)
		}
		return nil, errNotJSON
	}
	return token, nil
}

func (p *documentParser) object(schemas schemaSet) (any, error) {
	limit, declared := schemas.maxProperties()
	inside := p.report.mark()
	object := map[string]any{}
	for p.decoder.More() {
		start := p.decoder.InputOffset()
		token, err := p.decoder.Token()
		if err != nil {
			return nil, errNotJSON
		}
		name, _ := token.(string)
		_, given := object[name]
		if declared && !given && uint64(len(object)) == limit {
			return nil, p.refuseWhole(inside, "must have at most "+count(limit, "member"), true)
		}
		p.path = append(p.path, pathStep{name: name, index: -1})
		p.checkText(name, p.raw[start:p.decoder.InputOffset()])
		if given {
			p.refuse(checkDocument, control.FieldInvalid, "is given more than once")
		}
		value, err := p.value(schemas.member(name))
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

func (p *documentParser) array(schemas schemaSet) (any, error) {
	limit, declared := schemas.maxItems()
	items := schemas.items()
	inside := p.report.mark()
	array := []any{}
	for p.decoder.More() {
		if declared && uint64(len(array)) == limit {
			return nil, p.refuseWhole(inside, "must have at most "+count(limit, "item"), false)
		}
		p.path = append(p.path, pathStep{index: len(array)})
		value, err := p.value(items)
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

// refuseWhole refuses the collection being parsed as longer than its
// contract allows: one failure at its pointer, in place of those found
// inside it since inside. The rest of it is read, as JSON within budget,
// and nothing more of it is checked or kept, nor is the collection: the
// document holds null there, so the schema engine checks nothing inside
// it either. named says the collection is an object whose next member's
// name has been read.
func (p *documentParser) refuseWhole(inside reportMark, message string, named bool) error {
	p.report.withdraw(inside)
	p.refuse(checkSize, control.FieldTooLong, message)
	depth := len(p.path) + 1
	for first := true; first || p.decoder.More(); first = false {
		if named && !first {
			if _, err := p.decoder.Token(); err != nil {
				return errNotJSON
			}
		}
		if err := p.skip(depth); err != nil {
			return err
		}
	}
	if _, err := p.decoder.Token(); err != nil {
		return errNotJSON
	}
	return nil
}

// skip reads one value at depth as JSON within budget and keeps nothing.
func (p *documentParser) skip(depth int) error {
	if err := p.count(depth); err != nil {
		return err
	}
	token, err := p.decoder.Token()
	if err != nil {
		return errNotJSON
	}
	delimiter, opens := token.(json.Delim)
	if !opens {
		return nil
	}
	for p.decoder.More() {
		if delimiter == '{' {
			if _, err := p.decoder.Token(); err != nil {
				return errNotJSON
			}
		}
		if err := p.skip(depth + 1); err != nil {
			return err
		}
	}
	if _, err := p.decoder.Token(); err != nil {
		return errNotJSON
	}
	return nil
}

// checkText refuses a string or member name no store can hold. The decoder
// reads raw bytes that are not UTF-8, and half a surrogate pair, as U+FFFD,
// which the request did not say, so those are found in the raw token.
func (p *documentParser) checkText(text string, token []byte) {
	if !control.StorableText(text) || !utf8.Valid(token) || escapesHalfASurrogatePair(token) {
		p.refuse(checkDocument, control.FieldInvalidFormat, unstorableTextMessage)
	}
}

// refuse reports the value being parsed as failing check.
func (p *documentParser) refuse(by check, code string, message string) {
	p.report.add(by, p.path, code, message)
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
