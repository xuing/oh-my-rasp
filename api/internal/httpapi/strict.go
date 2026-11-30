package httpapi

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/generated"
)

type strictServer struct {
	// The generated strict interface is embedded while route migration is
	// incremental. Only methods explicitly wired in Server.Routes may be called.
	generated.StrictServerInterface
	server *Server
}

func (s *Server) openAPIStrictHandler() generated.ServerInterface {
	return generated.NewStrictHandlerWithOptions(&strictServer{server: s}, nil, generated.StrictHTTPServerOptions{
		RequestErrorHandlerFunc: func(w http.ResponseWriter, r *http.Request, err error) {
			var maxBytesErr *http.MaxBytesError
			if errors.As(err, &maxBytesErr) {
				writeErrorResponse(w, http.StatusBadRequest, "batch_too_large", "request body exceeds maximum size")
				return
			}
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_json", "message": err.Error()})
		},
		ResponseErrorHandlerFunc: func(w http.ResponseWriter, _ *http.Request, err error) {
			s.writeError(w, err)
		},
	})
}

func (s *strictServer) authorizeAgentReport(ctx context.Context, headerAppID string, appSecret string, bodyAppID string, environmentID string, agentID string) error {
	if headerAppID == "" || appSecret == "" || bodyAppID != headerAppID {
		return control.ErrUnauthorized
	}
	return s.server.store.AuthorizeAgent(ctx, headerAppID, appSecret, environmentID, agentID)
}

func (s *strictServer) authorizeAgent(ctx context.Context, appID string, appSecret string, environmentID string, agentID string) error {
	if appID == "" || appSecret == "" || agentID == "" {
		return control.ErrUnauthorized
	}
	if environmentID == "" && isAuthenticatedAgent(ctx, appID, agentID) {
		return nil
	}
	return s.server.store.AuthorizeAgent(ctx, appID, appSecret, environmentID, agentID)
}

func stringFromPointer(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}

func timeFromPointer(value *time.Time) time.Time {
	if value == nil {
		return time.Time{}
	}
	return *value
}

func boolFromPointerDefault(value *bool, fallback bool) bool {
	if value == nil {
		return fallback
	}
	return *value
}

func copyStringIntMap(values map[string]int) map[string]int {
	copied := make(map[string]int, len(values))
	for key, value := range values {
		copied[key] = value
	}
	return copied
}

func copyStringAnyMap(values map[string]any) map[string]interface{} {
	copied := make(map[string]interface{}, len(values))
	for key, value := range values {
		copied[key] = value
	}
	return copied
}
