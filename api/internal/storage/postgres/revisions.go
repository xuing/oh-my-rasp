package postgres

import "github.com/ohmyrasp/control-plane/internal/control"

// revise is the one check of a console edit against the revision of the
// resource it edits. The writer has read the row inside its console
// transaction, where nothing else can change it; when the edit was prepared
// against that revision the writer goes on and writes
// "revision = revision + 1" with its change, and otherwise the edit is
// refused with the resource as it is now.
func revise(resource string, current any, revision int64, expected int64) error {
	if revision != expected {
		return control.StaleRevision(resource, current)
	}
	return nil
}
