package control

import (
	"context"
	"fmt"
)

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

// ResourceOwners reads, by primary key, the application that owns each
// requested resource of one kind. A resource owned by the organization (a
// policy or alert rule without an application) maps to "". Ids that do not
// exist are absent from the result. Deleted-but-retained rows (recycle-bin
// events) are included: whether they are served is the operation's decision.
func (s *MemoryStore) ResourceOwners(_ context.Context, kind ResourceKind, ids []string) (map[string]string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	owners := make(map[string]string, len(ids))
	for _, id := range ids {
		owner, ok := "", false
		switch kind {
		case ResourceEnvironment:
			var environment Environment
			environment, ok = s.environments[id]
			owner = environment.ApplicationID
		case ResourceAgent:
			var agent Agent
			agent, ok = s.agents[id]
			owner = agent.ApplicationID
		case ResourceEvent:
			var event SecurityEvent
			event, ok = s.events[id]
			owner = event.ApplicationID
		case ResourcePolicy:
			var policy *memoryPolicy
			if policy, ok = s.livePolicy(id); ok {
				owner = policy.ApplicationID
			}
		case ResourceAlertRule:
			var rule AlertRule
			rule, ok = s.alertRules[id]
			ok = ok && s.alertRuleLiveLocked(rule)
			owner = rule.ApplicationID
		default:
			return nil, fmt.Errorf("unknown resource kind %q", kind)
		}
		if ok {
			owners[id] = owner
		}
	}
	return owners, nil
}
