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
	user, _ := store.GetUser(ctx, userID)
	patch.ExpectedRevision = user.Revision
	return store.UpdateUser(ctx, userID, patch)
}

// EditSystemSettings changes the installation's settings as the caller of ctx.
func EditSystemSettings(ctx context.Context, store control.Store, change control.SystemSettingsChange) (control.SystemSettings, error) {
	if settings, err := store.GetSystemSettings(ctx); err == nil {
		change.ExpectedRevision = settings.Revision
	}
	return store.UpdateSystemSettings(ctx, change)
}
