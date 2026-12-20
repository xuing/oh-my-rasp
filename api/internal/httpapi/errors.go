package httpapi

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"reflect"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/generated"
)

// errorClasses maps domain errors to their HTTP status and wire code, most
// specific first. The fallback message is used when the error carries no
// detail of its own.
var errorClasses = []struct {
	sentinel error
	status   int
	code     string
	fallback string
}{
	{control.ErrInvalidCredentials, http.StatusUnauthorized, "invalid_credentials", "Email or password is incorrect."},
	{control.ErrUnauthorized, http.StatusUnauthorized, "unauthorized", "Authentication is required."},
	{control.ErrForbidden, http.StatusForbidden, "forbidden", "You do not have permission to do this."},
	{control.ErrAgentNotFound, http.StatusNotFound, "agent_not_found", "Agent not found."},
	{control.ErrNotFound, http.StatusNotFound, "not_found", "The requested resource does not exist."},
	{control.ErrInvalid, http.StatusBadRequest, "invalid_request", "The request is invalid."},
	{control.ErrConflict, http.StatusConflict, "conflict", "The request conflicts with the current state."},
	{control.ErrUnavailable, http.StatusServiceUnavailable, "unavailable", "The service is temporarily unavailable. Try again later."},
	{control.ErrNotImplemented, http.StatusNotImplemented, "not_implemented", "This operation is not available on this server yet."},
}

func (s *Server) writeError(w http.ResponseWriter, err error) {
	var validation control.ValidationError
	if errors.As(err, &validation) && len(validation.Fields) > 0 {
		writeValidationError(w, "invalid_request", validation)
		return
	}
	if errors.Is(err, errBodiesBusy) {
		w.Header().Set("Retry-After", "1")
		writeErrorResponse(w, http.StatusTooManyRequests, "rate_limited", "The server is busy with other requests. Try again shortly.", nil)
		return
	}
	var conflict control.ConflictError
	if errors.As(err, &conflict) && conflict.Message != "" {
		var fields []control.FieldError
		if conflict.Field != "" {
			fields = []control.FieldError{{Path: conflict.Field, Code: control.FieldConflict, Message: cmp.Or(conflict.FieldMessage, "is already in use")}}
		}
		body := errorBody("conflict", conflict.Message, fields)
		if current, ok := conflict.Current.(currentBody); ok {
			writeJSON(w, http.StatusConflict, struct {
				generated.Error
				Current any `json:"current"`
			}{body, current.body})
			return
		}
		writeJSON(w, http.StatusConflict, body)
		return
	}
	for _, class := range errorClasses {
		if errors.Is(err, class.sentinel) {
			writeErrorResponse(w, class.status, class.code, errorDetail(err, class.sentinel, class.fallback), nil)
			return
		}
	}
	// The real error is logged, never sent: it may hold driver or internal text.
	if s != nil && s.logger != nil {
		s.logger.Error("internal server error", "error", err.Error())
	}
	writeErrorResponse(w, http.StatusInternalServerError, "internal_error", "The server could not complete the request.", nil)
}

// currentBody is the resource a stale edit collided with, in the body a GET
// of it answers the caller. writeError sends a conflict's current only in
// this form, so a domain value never reaches the wire as it is.
type currentBody struct{ body any }

// answerCurrent puts the resource of a stale edit's conflict into the body
// the caller of ctx is answered with: the operation's own context, the one
// its success path encodes with.
func answerCurrent(ctx context.Context, err error) error {
	var conflict control.ConflictError
	if !errors.As(err, &conflict) || conflict.Current == nil {
		return err
	}
	body := resourceBody(ctx, conflict.Current)
	conflict.Current = nil
	if body != nil {
		conflict.Current = currentBody{body}
	}
	return conflict
}

// resourceBody is the one map from a resource the console edits to its
// response body, as the operation that edits it answers on success.
func resourceBody(ctx context.Context, resource any) any {
	switch resource := resource.(type) {
	case control.User:
		return openAPIUser(resource)
	case control.Application:
		return openAPIApplication(resource)
	case control.Environment:
		return openAPIEnvironment(resource)
	case control.AgentView:
		return openAPIAgent(resource)
	case control.Policy:
		return policyBody(ctx, resource)
	case control.AlertRule:
		return alertRuleBody(ctx, resource)
	case control.SystemSettings:
		return openAPISystemSettings(resource)
	}
	return nil
}

// writeRequestError answers a request whose body the edge could not read as
// one document, or the binder could not decode. Agent clients keep the
// frozen agent contract, where every such body is invalid_json.
func (s *Server) writeRequestError(w http.ResponseWriter, r *http.Request, err error) {
	var tooLarge overBudget
	if errors.As(err, &tooLarge) {
		writeErrorResponse(w, http.StatusBadRequest, "batch_too_large", string(tooLarge), nil)
		return
	}
	if errors.Is(err, errBodiesBusy) || errors.Is(err, errBindingFallback) {
		s.writeError(w, err)
		return
	}
	if errors.Is(err, errNotJSONMediaType) {
		writeErrorResponse(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "Request body must be declared application/json.", nil)
		return
	}
	var code, message string
	var fields []control.FieldError
	var malformed bodyError
	var invalid control.ValidationError
	switch {
	case errors.As(err, &malformed):
		code, message = "invalid_json", string(malformed)
	case errors.As(err, &invalid):
		code = "invalid_request"
		if isAgentClient(r.Context()) {
			code = "invalid_json"
		}
		writeValidationError(w, code, invalid)
		return
	default:
		code, message, fields = describeDecodeError(err)
	}
	if isAgentClient(r.Context()) {
		code = "invalid_json"
	}
	writeErrorResponse(w, http.StatusBadRequest, code, message, fields)
}

// writeParameterError answers a path, query or header parameter the
// generated router could not bind. It runs only after authentication, so a
// caller without credentials never sees it.
func (s *Server) writeParameterError(w http.ResponseWriter, _ *http.Request, err error) {
	field := describeParameterError(err)
	writeErrorResponse(w, http.StatusBadRequest, "invalid_request", sentence(control.FieldName(field.Path)+" "+field.Message), []control.FieldError{field})
}

// describeParameterError names the parameter as /<name> and explains the
// problem without parser or Go type text.
func describeParameterError(err error) control.FieldError {
	var (
		missing  *generated.RequiredParamError
		header   *generated.RequiredHeaderError
		repeated *generated.TooManyValuesForParamError
		format   *generated.InvalidParamFormatError
		decoded  *generated.UnmarshalingParamError
		cookie   *generated.UnescapedCookieParamError
	)
	switch {
	case errors.As(err, &missing):
		return parameterField(missing.ParamName, control.FieldRequired, "is required")
	case errors.As(err, &header):
		return parameterField(header.ParamName, control.FieldRequired, "is required")
	case errors.As(err, &repeated):
		return parameterField(repeated.ParamName, control.FieldInvalid, "must be given once")
	case errors.As(err, &format):
		var number *strconv.NumError
		var timestamp *time.ParseError
		switch {
		case errors.As(format.Err, &number) && number.Func == "ParseFloat":
			return parameterField(format.ParamName, control.FieldInvalidType, "must be a number")
		case errors.As(format.Err, &number) && number.Func == "ParseBool":
			return parameterField(format.ParamName, control.FieldInvalidType, "must be true or false")
		case errors.As(format.Err, &number):
			return parameterField(format.ParamName, control.FieldInvalidType, "must be an integer")
		case errors.As(format.Err, &timestamp):
			return parameterField(format.ParamName, control.FieldInvalidFormat, "must be an RFC 3339 date-time")
		}
		return parameterField(format.ParamName, control.FieldInvalidFormat, "is not in the expected format")
	case errors.As(err, &decoded):
		return parameterField(decoded.ParamName, control.FieldInvalidFormat, "is not in the expected format")
	case errors.As(err, &cookie):
		return parameterField(cookie.ParamName, control.FieldInvalidFormat, "is not in the expected format")
	}
	// Every binder error above names its parameter; this answers one that
	// a future generator version might add.
	return control.FieldError{Path: "", Code: control.FieldInvalidFormat, Message: "is not in the expected format"}
}

func parameterField(name string, code string, message string) control.FieldError {
	return control.FieldError{Path: "/" + jsonPointerEscaper.Replace(name), Code: code, Message: message}
}

// describeDecodeError explains a JSON decoding failure without decoder or Go
// type text.
func describeDecodeError(err error) (code string, message string, fields []control.FieldError) {
	var typeErr *json.UnmarshalTypeError
	var syntaxErr *json.SyntaxError
	switch {
	case errors.As(err, &typeErr):
		field := control.FieldError{Path: jsonPointer(typeErr.Field), Code: control.FieldInvalidType, Message: "must be " + jsonTypeName(typeErr.Type)}
		return "invalid_request", sentence(control.FieldName(field.Path) + " " + field.Message), []control.FieldError{field}
	case errors.As(err, &syntaxErr), errors.Is(err, io.ErrUnexpectedEOF):
		return "invalid_json", "Request body is not valid JSON.", nil
	case errors.Is(err, io.EOF):
		return "invalid_json", "Request body is required.", nil
	default:
		// A member's own decoder rejected it (an email or a timestamp); the
		// decoder does not say which member.
		return "invalid_request", "Request body contains a value in the wrong format.", nil
	}
}

// jsonPointer turns encoding/json's dotted field path ("rules.0.hook") into a
// JSON pointer ("/rules/0/hook"). encoding/json already escapes "~" and "/".
func jsonPointer(field string) string {
	if field == "" {
		return ""
	}
	return "/" + strings.ReplaceAll(field, ".", "/")
}

func jsonTypeName(t reflect.Type) string {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	switch t.Kind() {
	case reflect.String:
		return "a string"
	case reflect.Bool:
		return "true or false"
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return "an integer"
	case reflect.Float32, reflect.Float64:
		return "a number"
	case reflect.Slice, reflect.Array:
		return "an array"
	default:
		return "an object"
	}
}

// errorDetail extracts the text a domain error adds to its sentinel
// (fmt.Errorf("%w: user name is required", ErrInvalid)) as a sentence. Text
// that is not in that shape may carry internal context, so it is replaced by
// the fallback.
func errorDetail(err error, sentinel error, fallback string) string {
	detail, ok := strings.CutPrefix(err.Error(), sentinel.Error()+": ")
	if !ok || strings.TrimSpace(detail) == "" {
		return fallback
	}
	first, size := utf8.DecodeRuneInString(detail)
	return sentence(string(unicode.ToUpper(first)) + detail[size:])
}

// sentence ends text with a full stop unless it already ends a sentence.
func sentence(text string) string {
	text = strings.TrimSpace(text)
	if strings.HasSuffix(text, ".") || strings.HasSuffix(text, "?") || strings.HasSuffix(text, "!") {
		return text
	}
	return text + "."
}

func writeErrorResponse(w http.ResponseWriter, status int, code string, message string, fields []control.FieldError) {
	writeJSON(w, status, errorBody(code, message, fields))
}

// writeValidationError answers the invalid members validation lists, saying
// when it lists only some.
func writeValidationError(w http.ResponseWriter, code string, validation control.ValidationError) {
	body := errorBody(code, sentence(validation.Error()), validation.Fields)
	if validation.Truncated {
		body.FieldsTruncated = &validation.Truncated
	}
	writeJSON(w, http.StatusBadRequest, body)
}

func errorBody(code string, message string, fields []control.FieldError) generated.Error {
	body := generated.Error{Error: code, Message: message}
	if len(fields) > 0 {
		wire := make([]generated.FieldError, 0, len(fields))
		for _, field := range fields {
			wire = append(wire, generated.FieldError{Path: field.Path, Code: generated.FieldErrorCode(field.Code), Message: field.Message})
		}
		body.Fields = &wire
	}
	return body
}
