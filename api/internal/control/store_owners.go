package control

import ()

// ResourceKind names a resource whose owning application authorization looks
// up before an operation runs.
type ResourceKind string

const (
	ResourceEnvironment ResourceKind = "environment"
	ResourceAgent       ResourceKind = "agent"
	ResourceEvent       ResourceKind = "event"
	ResourcePolicy      ResourceKind = "policy"
	ResourceAlertRule   ResourceKind = "alert_rule"
)
