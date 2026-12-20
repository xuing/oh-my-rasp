package control

import (
	"cmp"
	"strings"
	"time"
)

// RegisteredAgent is the agent a registration stores, in every store: the
// members the registration states (environment, host name, runtime, version)
// and what the server owns. Nothing else of the caller's value is kept, its
// runtime state pointer least of all.
func RegisteredAgent(appID string, input Agent, registeredAt time.Time) Agent {
	return Agent{
		ID: newID("agt"), ApplicationID: appID, EnvironmentID: input.EnvironmentID,
		Hostname: input.Hostname, Version: input.Version, Runtime: cmp.Or(strings.TrimSpace(input.Runtime), DefaultAgentRuntime),
		Status: "online", LastSeenAt: registeredAt, RegisteredAt: registeredAt,
	}
}

// ValidateAgentRegistration checks what a registration must name before a
// store looks anything up. An environment that does not exist is not
// invalid input; the store answers ErrNotFound for it.
func ValidateAgentRegistration(input Agent) error {
	if strings.TrimSpace(input.EnvironmentID) == "" {
		return InvalidField("/environment_id", FieldRequired, "is required")
	}
	return nil
}

// latest is the later of two instants.
func latest(a time.Time, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

func NormalizeAgentIDs(ids []string) []string { return normalizedIDs(ids) }

func normalizedIDs(ids []string) []string {
	seen := map[string]struct{}{}
	result := make([]string, 0, len(ids))
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		result = append(result, id)
	}
	return result
}
