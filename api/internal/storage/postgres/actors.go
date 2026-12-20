package postgres

import (
	"context"

	"github.com/ohmyrasp/control-plane/internal/control"
)

// A change records who made it in three columns beside it (<what>_by,
// <what>_by_email, <what>_by_name): the id, and the email and name the account
// had then. They link to nothing, so renaming or deleting the user changes
// none of it. These two functions are the only way in and out.

// callerActor is the caller, as the door read the account, for an audit entry
// and for the *_by columns of the change it describes.
func callerActor(ctx context.Context) control.RecordedActor {
	caller := control.Caller(ctx)
	return control.UserActor(caller.ID, caller.Email, caller.Name)
}

// storedActor is the actor three *_by columns hold (read with COALESCE to
// ”). A change recorded with no user id was made by the system: a migration
// or a maintenance job.
func storedActor(id string, email string, name string) control.RecordedActor {
	if id == "" {
		return control.RecordedActor{Kind: control.ActorSystem}
	}
	return control.UserActor(id, email, name)
}
