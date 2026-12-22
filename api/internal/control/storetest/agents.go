package storetest

import (
	"context"
	"testing"

	"github.com/ohmyrasp/control-plane/internal/control"
)

// RegisterAgent registers input as the edge does for an agent that presents
// the application's secret: it authenticates, then registers with the
// credential it was given.
func RegisterAgent(ctx context.Context, store control.Store, appID string, secret string, input control.Agent) (control.Agent, error) {
	credential, err := store.AuthorizeAgent(ctx, appID, secret, "", "")
	if err != nil {
		return control.Agent{}, err
	}
	return store.RegisterAgent(AsAgent(ctx, credential), input)
}

// AsAgentOf is t's context as the edge hands it to the store for a request of
// an agent of app, authenticated with the application's secret.
func AsAgentOf(t testing.TB, store control.Store, app control.Application) context.Context {
	t.Helper()
	credential, err := store.AuthorizeAgent(t.Context(), app.ID, app.Secret, "", "")
	if err != nil {
		t.Fatalf("authenticate as an agent of %s: %v", app.ID, err)
	}
	return AsAgent(t.Context(), credential)
}
