package postgres

import (
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/control/storetest"
)

func TestPostgresStoreRejectsDuplicateNames(t *testing.T) {
	store, adminID := openSeededStore(t)
	storetest.UniqueNames(t, store, adminID)
}

func TestPostgresStoreListsApplicationsWithoutSecrets(t *testing.T) {
	store, adminID := openSeededStore(t)
	storetest.ApplicationListOmitsSecrets(t, store, adminID)
}

func TestPostgresStoreAgentRegistrationNeedsEnvironment(t *testing.T) {
	store, adminID := openSeededStore(t)
	storetest.AgentRegistrationNeedsEnvironment(t, store, adminID)
}

func TestPostgresStoreResourceOwnersByPrimaryKey(t *testing.T) {
	store, adminID := openSeededStore(t)
	storetest.ResourceOwnersByPrimaryKey(t, store, adminID)
}

// Leases and retry delays are kept on the database's clock, so time passes
// for them when the test moves them back; the store's own clock only orders
// what the test creates.
func TestPostgresStoreAlertRulesAndDeliveries(t *testing.T) {
	for name, check := range storetest.AlertScenarios {
		t.Run(name, func(t *testing.T) {
			store, adminID := openScratchStore(t)
			store.now = storetest.NewClock().Now
			check(t, storetest.AlertHarness{Store: store, Actor: adminID, Elapse: func(t *testing.T, d time.Duration) {
				t.Helper()
				if _, err := store.db.ExecContext(t.Context(), `
					UPDATE alert_deliveries
					SET lease_until = lease_until - $1::bigint * interval '1 microsecond',
						next_attempt_at = next_attempt_at - $1::bigint * interval '1 microsecond',
						dispatching_at = dispatching_at - $1::bigint * interval '1 microsecond'
				`, d.Microseconds()); err != nil {
					t.Fatal(err)
				}
			}, StoredDeliveries: func(t *testing.T, applicationID string) int {
				t.Helper()
				var stored int
				if err := store.db.QueryRowContext(t.Context(), `SELECT count(*) FROM alert_deliveries WHERE application_id = $1`, applicationID).Scan(&stored); err != nil {
					t.Fatal(err)
				}
				return stored
			}, StoreEarlierRule: func(t *testing.T, rule control.AlertRule) string {
				t.Helper()
				// An earlier version does not know legacy_condition, so its
				// rules take the column's default.
				id := control.NewID("alr")
				if _, err := store.db.ExecContext(t.Context(), `
					INSERT INTO alert_rules (id, organization_id, application_id, name, enabled, event_type, severity, condition, target)
					VALUES ($1, $2, NULLIF($3, ''), $4, true, $5, $6, $7, $8)
				`, id, store.organizationID, rule.ApplicationID, rule.Name, rule.EventType, rule.Severity, rule.Condition, rule.Target); err != nil {
					t.Fatal(err)
				}
				return id
			}})
		})
	}
}
