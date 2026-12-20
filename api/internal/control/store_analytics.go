package control

import (
	"time"
)

// observabilityRows is how many rows each dataset keeps, most costly first.
const observabilityRows = 100

// matches reports whether a record of the given application, environment and
// time belongs to the query's window [From, To). Records keep whole
// milliseconds, as the ClickHouse tables do, and are compared with the window's
// bounds as given.
func (q ObservabilityQuery) matches(applicationID, environmentID string, at time.Time) bool {
	if !q.Scope.Matches(applicationID, q.ApplicationID) || (q.EnvironmentID != "" && q.EnvironmentID != environmentID) {
		return false
	}
	at = at.Truncate(time.Millisecond)
	return (q.From.IsZero() || !at.Before(q.From)) && (q.To.IsZero() || at.Before(q.To))
}
