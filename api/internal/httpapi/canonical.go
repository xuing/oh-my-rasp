package httpapi

import (
	"context"
	"errors"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/go-chi/chi/v5"
	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/generated"
	"github.com/ohmyrasp/control-plane/internal/plan"
)

// bodyReadTimeout bounds how long a request may take to send its body, so a
// client that trickles one cannot hold its share of bodyRoom, and a
// connection, for longer. Tests change it.
var bodyReadTimeout = 30 * time.Second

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

// errNotJSONMediaType is a body not declared application/json.
var errNotJSONMediaType = errors.New("the request body is not declared application/json")

// canonicalInputs reads a request as its operation's plan says, once, after
// its caller is authenticated, so every later reader sees the same request.
// A path parameter no store can hold (control.StorableText) names nothing:
// 404. The query becomes the declared values the edge read
// (canonicalQuery), a declared header must be given once, and every
// parameter is held to its schema; a request these refuse is answered
// before its body is admitted or read. A body is read only when the
// operation declares one, with room for what reading it can cost among the
// bodies held (holdBody), straight into the value the operation's handler
// takes (plan.Body.Decode), which the generated handler is handed
// (generated.RequestBody): nothing reads the body again. Every member that
// breaks the contract is reported; only a body that is not one JSON
// document, or is over its limits, is refused at once.
func (s *Server) canonicalInputs(op *plan.Operation) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			route := chi.RouteContext(r.Context())
			if route != nil && !allStorable(route.URLParams.Values) {
				s.writeError(w, control.ErrNotFound)
				return
			}
			report := &plan.Report{}
			r, query := canonicalQuery(r, op.Parameters, report)
			for _, parameter := range op.Parameters {
				var values []string
				switch parameter.In {
				case openapi3.ParameterInQuery:
					values = query[parameter.Name]
				case openapi3.ParameterInHeader:
					// A declared header is a scalar, given once, as the
					// binder requires; the caller has authenticated with
					// its first value.
					if values = r.Header.Values(parameter.Name); len(values) > 1 {
						report.Add(parameter.Pointer, control.FieldInvalid, parameter.TooMany)
						continue
					}
				case openapi3.ParameterInPath:
					if route != nil {
						values = []string{route.URLParam(parameter.Name)}
					}
				}
				parameter.Check(values, report)
			}
			if err := report.Err(); err != nil {
				s.writeError(w, err)
				return
			}
			// No one reads the body the request came with: an operation
			// that declares none takes none, and one that declares one is
			// handed the value read from it.
			sent, length := r.Body, r.ContentLength
			r.Body, r.ContentLength = http.NoBody, 0
			if op.Body == nil {
				next.ServeHTTP(w, r)
				return
			}
			err := s.holdBody(r, length, op.Body, func() {
				// A server or connection that cannot take a deadline is
				// read without.
				controller := http.NewResponseController(w)
				_ = controller.SetReadDeadline(time.Now().Add(bodyReadTimeout))
				value, err := op.Body.Decode(sent, length, report)
				if err == nil {
					err = report.Err()
				}
				if err != nil {
					s.writeRequestError(w, r, err)
					return
				}
				_ = controller.SetReadDeadline(time.Time{})
				next.ServeHTTP(w, r.WithContext(generated.WithRequestBody(r.Context(), value)))
			})
			if err != nil {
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
// of its URL, so the edge and the binder read the same values: Go's own
// reader, which the binder uses, reads nothing of a query of more than
// 10,000 pairs, and no parameter the operation does not declare reaches
// it. Reported at /<name>: a parameter given more than once, unless it is
// an array (the binder would bind the first), and an array given more
// values than it declares; a value not percent-encoded correctly or
// holding a semicolon (Go's reader drops it without a word, as if it were
// not given). A parameter's values are kept only up to the first one past
// what it takes, so a query costs what its operation declares, not what
// the client sends.
func canonicalQuery(r *http.Request, parameters []*plan.Parameter, report *plan.Report) (*http.Request, url.Values) {
	declared := map[string]*plan.Parameter{}
	for _, parameter := range parameters {
		if parameter.In == openapi3.ParameterInQuery {
			declared[parameter.Name] = parameter
		}
	}
	query, given := url.Values{}, map[*plan.Parameter]int{}
	for pair := range strings.SplitSeq(r.URL.RawQuery, "&") {
		rawName, rawValue, _ := strings.Cut(pair, "=")
		name, err := url.QueryUnescape(rawName)
		parameter := declared[name]
		if err != nil || parameter == nil || given[parameter] > parameter.Takes {
			continue
		}
		given[parameter]++
		value, err := url.QueryUnescape(rawValue)
		if err != nil || strings.Contains(rawValue, ";") {
			report.Add(parameter.Pointer, control.FieldInvalidFormat, "must be correctly percent-encoded")
			continue
		}
		query[name] = append(query[name], value)
	}
	for parameter, times := range given {
		switch {
		case parameter.Takes == 1 && times > 1:
			report.Add(parameter.Pointer, control.FieldInvalid, parameter.TooMany)
		case times > parameter.Takes:
			report.Add(parameter.Pointer, control.FieldTooLong, parameter.TooMany)
		}
	}
	canonical := *r.URL
	canonical.RawQuery = query.Encode()
	r = r.WithContext(r.Context())
	r.URL = &canonical
	return r, query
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
