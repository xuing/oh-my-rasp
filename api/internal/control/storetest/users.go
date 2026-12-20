package storetest

import (
	"context"
	"testing"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/tenancy"
)

// Actor is a signed-in user as a request of theirs reaches the store: the
// session they presented and the account behind it.
type Actor struct {
	User         control.User
	SessionToken string
}

// In is ctx as the edge hands it to the store for a request of the actor's:
// it carries their authorization, which admits every signed-in user, and
// their scope.
func (a Actor) In(ctx context.Context) context.Context {
	ctx = control.WithAuthorization(ctx, control.Authorization{SessionToken: a.SessionToken, User: a.User})
	return tenancy.WithScope(ctx, a.User.EntitlementScope())
}

// SignIn signs the user in and returns them as the actor of their requests.
func SignIn(t *testing.T, store control.Store, email string, password string) Actor {
	t.Helper()
	session, _, err := store.Login(t.Context(), email, password)
	if err != nil {
		t.Fatalf("sign in %s: %v", email, err)
	}
	user, err := store.UserForToken(t.Context(), session.Token)
	if err != nil {
		t.Fatalf("read the session of %s: %v", email, err)
	}
	return Actor{User: user, SessionToken: session.Token}
}

// AsAgent is ctx as the edge hands it to the store for a request of an agent
// that authenticated with credential (what store.AuthorizeAgent returned).
func AsAgent(ctx context.Context, credential control.AgentCredential) context.Context {
	return control.WithAgentCredential(ctx, credential)
}
