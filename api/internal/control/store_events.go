package control

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"strings"
)

// canonicalEventAttributes reads attributes the way stored ones read back
// from Postgres: through JSON, so numbers, nested values and absent
// attributes look alike before and after they are stored, and the store
// shares nothing with the caller's map.
func canonicalEventAttributes(attributes map[string]any) (map[string]any, error) {
	encoded, err := json.Marshal(attributes)
	if err != nil {
		return nil, fmt.Errorf("%w: event attributes are not valid JSON", ErrInvalid)
	}
	canonical := map[string]any{}
	if err := json.Unmarshal(encoded, &canonical); err != nil || canonical == nil {
		canonical = map[string]any{}
	}
	return canonical, nil
}

// cloneEventAttributes copies attributes that are already canonical: maps,
// slices and scalars.
func cloneEventAttributes(attributes map[string]any) map[string]any {
	if attributes == nil {
		return nil
	}
	cloned := make(map[string]any, len(attributes))
	for key, value := range attributes {
		cloned[key] = cloneJSONValue(value)
	}
	return cloned
}

func cloneJSONValue(value any) any {
	switch typed := value.(type) {
	case map[string]any:
		return cloneEventAttributes(typed)
	case []any:
		cloned := make([]any, len(typed))
		for i, item := range typed {
			cloned[i] = cloneJSONValue(item)
		}
		return cloned
	case []string:
		// The string lists the store writes into audit details.
		return slices.Clone(typed)
	default:
		return value
	}
}

// ValidateReportedPolicyVersion refuses, at pointer, a policy version an
// agent reports that no store can hold: every table that holds a policy
// version stores it as a PostgreSQL INTEGER, 32 bits, while the agent
// contract reads it into a Go int.
func ValidateReportedPolicyVersion(pointer string, version int) error {
	if version < math.MinInt32 || version > math.MaxInt32 {
		return InvalidField(pointer, FieldOutOfRange, fmt.Sprintf("must be between %d and %d", math.MinInt32, math.MaxInt32))
	}
	return nil
}

// ScopedBatchEventID derives a deterministic storage ID scoped to
// (application_id, environment_id, agent_id, client_event_id) so distinct
// agents or scopes reusing the same client_event_id never collide.
func ScopedBatchEventID(applicationID string, environmentID string, agentID string, clientEventID string) string {
	clientEventID = strings.TrimSpace(clientEventID)
	if clientEventID == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(
		strings.TrimSpace(applicationID) + "\x00" +
			strings.TrimSpace(environmentID) + "\x00" +
			strings.TrimSpace(agentID) + "\x00" +
			clientEventID,
	))
	return "evt_" + hex.EncodeToString(sum[:16])
}
