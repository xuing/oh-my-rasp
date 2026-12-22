package generated

import (
	"context"
	"net/http"
)

type requestBodyKey struct{}

// WithRequestBody returns ctx carrying body, the request body the edge read:
// a pointer to the JSONRequestBody of the operation the request is for.
func WithRequestBody(ctx context.Context, body any) context.Context {
	return context.WithValue(ctx, requestBodyKey{}, body)
}

// RequestBody is the body the edge read for r, nil when it carries none of
// type T. The generated strict handlers hand it to their operation in place
// of decoding the body themselves (api/strict-http.tmpl).
func RequestBody[T any](r *http.Request) *T {
	body, _ := r.Context().Value(requestBodyKey{}).(*T)
	return body
}
