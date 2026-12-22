package control

import "fmt"

// Every resource the console edits carries a revision. It advances with each
// console edit of that resource and with nothing else: not a sign-in, not a
// heartbeat, not an agent's report, not a worker. An edit names the revision
// it was prepared against (expected_revision), and one prepared against a
// revision the resource has left is refused with the resource as it is now,
// so the second of two administrators sees the first one's change instead of
// overwriting it.
//
// What advances what:
//
//	user                 its patch, a password reset, its own password change
//	application          its patch (a secret rotation has its own version)
//	environment          its patch
//	agent                its patch (never a heartbeat or a report)
//	policy               its patch (versions are immutable and are created
//	                     against based_on_latest, the latest version number)
//	alert rule           its patch (never a delivery)
//	system settings      a change that changes something
//	scope settings       every write that feeds the scope (its own composite revision)
//	policy assignments   every assignment change (one revision for the installation)

// StaleRevision is the conflict for an edit of resource prepared against a
// revision it has left; current is the resource as it is now.
func StaleRevision(resource string, current any) ConflictError {
	return ConflictError{
		Resource:     resource,
		Field:        "/expected_revision",
		Message:      fmt.Sprintf("The %s changed after you loaded this page. Review the latest version and try again.", resource),
		FieldMessage: "is not the current revision",
		Current:      current,
	}
}

// StaleLatestVersion is the conflict for a policy version drafted when the
// policy's latest version was another one; current is the policy as it is now.
func StaleLatestVersion(current any) ConflictError {
	return ConflictError{
		Resource:     "policy",
		Field:        "/based_on_latest",
		Message:      "A newer version of this policy was created after you started. Review it and try again.",
		FieldMessage: "is not the latest version",
		Current:      current,
	}
}
