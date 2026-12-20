package storetest

import (
	"context"

	"github.com/ohmyrasp/control-plane/internal/control"
)

// The console edits a resource it has loaded, and sends back the revision it
// loaded. These helpers do the same for a test whose subject is not the
// revision: they read the resource now and edit it from there. A resource
// that cannot be read is edited from revision 0, which the store answers
// with whatever stops the edit first (not found, forbidden).

// EditUser updates the user as the caller of ctx.
func EditUser(ctx context.Context, store control.Store, userID string, patch control.UserPatch) (control.User, error) {
	patch.ExpectedRevision = userRevision(ctx, store, userID)
	return store.UpdateUser(ctx, userID, patch)
}

// ResetPassword sets the user's password as the caller of ctx.
func ResetPassword(ctx context.Context, store control.Store, userID string, password string) error {
	_, err := store.ResetUserPassword(ctx, userID, password, userRevision(ctx, store, userID))
	return err
}

// EditApplication updates the application as the caller of ctx.
func EditApplication(ctx context.Context, store control.Store, appID string, patch control.ApplicationPatch) (control.Application, error) {
	if app, err := store.GetApplication(ctx, appID); err == nil {
		patch.ExpectedRevision = app.Revision
	}
	return store.UpdateApplication(ctx, appID, patch)
}

// EditAgent updates the agent as the caller of ctx.
func EditAgent(ctx context.Context, store control.Store, agentID string, patch control.AgentPatch) (control.AgentView, error) {
	if agent, err := store.GetAgent(ctx, agentID); err == nil {
		patch.ExpectedRevision = agent.Revision
	}
	return store.UpdateAgent(ctx, agentID, patch)
}

// EditSystemSettings changes the installation's settings as the caller of ctx.
func EditSystemSettings(ctx context.Context, store control.Store, change control.SystemSettingsChange) (control.SystemSettings, error) {
	if settings, err := store.GetSystemSettings(ctx); err == nil {
		change.ExpectedRevision = settings.Revision
	}
	return store.UpdateSystemSettings(ctx, change)
}

// EditEnvironment updates the environment as the caller of ctx.
func EditEnvironment(ctx context.Context, store control.Store, appID string, envID string, patch control.EnvironmentPatch) (control.Environment, error) {
	if app, err := store.GetApplication(ctx, appID); err == nil {
		for _, env := range app.Environments {
			if env.ID == envID {
				patch.ExpectedRevision = env.Revision
			}
		}
	}
	return store.UpdateEnvironment(ctx, appID, envID, patch)
}

func userRevision(ctx context.Context, store control.Store, userID string) int64 {
	user, _ := store.GetUser(ctx, userID)
	return user.Revision
}
