package httpapi

import (
	"context"
	"net/http"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/generated"
)

// strictServer implements every operation of the contract. Each area's
// operations live in their own strict_<area>.go file.
type strictServer struct {
	server *Server
}

var _ generated.StrictServerInterface = (*strictServer)(nil)

func (s *Server) openAPIStrictHandler() generated.ServerInterface {
	return generated.NewStrictHandlerWithOptions(&strictServer{server: s}, []generated.StrictMiddlewareFunc{s.authorize}, generated.StrictHTTPServerOptions{
		RequestErrorHandlerFunc: s.writeRequestError,
		ResponseErrorHandlerFunc: func(w http.ResponseWriter, _ *http.Request, err error) {
			s.writeError(w, err)
		},
	})
}

// authorizeAgentReport checks that the application, environment and agent a
// report names are the ones its request authenticated as. The credential the
// report's write confirms is the one authenticateAgent put in ctx.
func (s *strictServer) authorizeAgentReport(ctx context.Context, headerAppID string, appSecret string, bodyAppID string, environmentID string, agentID string) error {
	if headerAppID == "" || appSecret == "" || bodyAppID != headerAppID {
		return control.ErrUnauthorized
	}
	_, err := s.server.store.AuthorizeAgent(ctx, headerAppID, appSecret, environmentID, agentID)
	return err
}

func (s *strictServer) authorizeAgent(ctx context.Context, appID string, appSecret string, environmentID string, agentID string) error {
	if appID == "" || appSecret == "" || agentID == "" {
		return control.ErrUnauthorized
	}
	if environmentID == "" && isAuthenticatedAgent(ctx, appID, agentID) {
		return nil
	}
	_, err := s.server.store.AuthorizeAgent(ctx, appID, appSecret, environmentID, agentID)
	return err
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

func copyStringAnyMap(values map[string]any) map[string]interface{} {
	copied := make(map[string]interface{}, len(values))
	for key, value := range values {
		copied[key] = value
	}
	return copied
}
