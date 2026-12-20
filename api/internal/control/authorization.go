package control

import "context"

// Owners resolves resources of one kind to the applications that own them,
// as of the moment it is called. Ids that name nothing are absent.
type Owners func(ctx context.Context, kind ResourceKind, ids []string) (map[string]string, error)

// Authorization is the standing of a console request: the session it came
// with, and the rule that decides whether a user may make it. The edge
// evaluates the rule when the request arrives, to refuse early. The store
// evaluates it again inside the write's transaction, against the account as
// it is once the installation lock is held, so a session revoked, a role
// removed or an application taken away in between ends the request.
type Authorization struct {
	SessionToken string
	// User is the account as it was when the rule last held.
	User User
	// Allows reports whether user may make the request. A nil rule admits
	// every signed-in user.
	Allows func(ctx context.Context, user User, owners Owners) error
}

type authorizationKey struct{}

func WithAuthorization(ctx context.Context, authorization Authorization) context.Context {
	return context.WithValue(ctx, authorizationKey{}, authorization)
}

// AuthorizationFrom is the authorization the context carries. A console write
// without one is refused.
func AuthorizationFrom(ctx context.Context) (Authorization, bool) {
	authorization, ok := ctx.Value(authorizationKey{}).(Authorization)
	return authorization, ok && authorization.SessionToken != ""
}

// Caller is the signed-in user behind the context. Inside a console write it
// is the account as revalidated under the installation lock.
func Caller(ctx context.Context) User {
	authorization, _ := AuthorizationFrom(ctx)
	return authorization.User
}

// AgentCredential is what an agent request authenticated with: the
// application and the version of its secret. An agent write confirms the
// version is still current once it holds the installation lock, so a request
// admitted before a rotation writes nothing after it.
type AgentCredential struct {
	ApplicationID string
	SecretVersion int64
}

type agentCredentialKey struct{}

func WithAgentCredential(ctx context.Context, credential AgentCredential) context.Context {
	return context.WithValue(ctx, agentCredentialKey{}, credential)
}

func AgentCredentialFrom(ctx context.Context) (AgentCredential, bool) {
	credential, ok := ctx.Value(agentCredentialKey{}).(AgentCredential)
	return credential, ok && credential.ApplicationID != ""
}
