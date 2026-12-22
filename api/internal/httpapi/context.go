package httpapi

import (
	"context"

	"github.com/ohmyrasp/control-plane/internal/control"
)

type userContextKey struct{}

type sessionTokenContextKey struct{}

type authenticatedAgentKey struct{}

type agentClientKey struct{}

type authenticatedAgent struct {
	appID   string
	agentID string
}

func withUser(ctx context.Context, user control.User) context.Context {
	return context.WithValue(ctx, userContextKey{}, user)
}

func userFromContext(ctx context.Context) control.User {
	user, _ := ctx.Value(userContextKey{}).(control.User)
	return user
}

func withSessionToken(ctx context.Context, token string) context.Context {
	return context.WithValue(ctx, sessionTokenContextKey{}, token)
}

func sessionTokenFromContext(ctx context.Context) string {
	token, _ := ctx.Value(sessionTokenContextKey{}).(string)
	return token
}

func withAuthenticatedAgent(ctx context.Context, appID string, agentID string) context.Context {
	return context.WithValue(ctx, authenticatedAgentKey{}, authenticatedAgent{appID: appID, agentID: agentID})
}

func isAuthenticatedAgent(ctx context.Context, appID string, agentID string) bool {
	auth, ok := ctx.Value(authenticatedAgentKey{}).(authenticatedAgent)
	return ok && auth.appID == appID && auth.agentID == agentID
}

// withAgentClient marks a request authenticated with an application secret:
// an agent or daemon, which is served the frozen agent error contract.
func withAgentClient(ctx context.Context) context.Context {
	return context.WithValue(ctx, agentClientKey{}, true)
}

func isAgentClient(ctx context.Context) bool {
	agent, _ := ctx.Value(agentClientKey{}).(bool)
	return agent
}
