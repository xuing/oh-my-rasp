package control_test

import (
	"context"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/control/storetest"
)

func TestMemoryStoreRejectsDuplicateNames(t *testing.T) {
	storetest.UniqueNames(t, control.NewMemoryStore(time.Now), "usr_admin")
}

func TestMemoryStoreListsApplicationsWithoutSecrets(t *testing.T) {
	storetest.ApplicationListOmitsSecrets(t, control.NewMemoryStore(time.Now), "usr_admin")
}

func TestMemoryStoreAgentRegistrationNeedsEnvironment(t *testing.T) {
	storetest.AgentRegistrationNeedsEnvironment(t, control.NewMemoryStore(time.Now), "usr_admin")
}

func TestMemoryStoreResourceOwnersByPrimaryKey(t *testing.T) {
	storetest.ResourceOwnersByPrimaryKey(t, control.NewMemoryStore(time.Now), "usr_admin")
}

func TestMemoryStoreOverviewCounts(t *testing.T) {
	storetest.OverviewCounts(t, control.NewMemoryStore(time.Now), "usr_admin")
}

func TestMemoryStoreOverviewFoldsSpellings(t *testing.T) {
	storetest.OverviewFoldsSpellings(t, control.NewMemoryStore(time.Now), "usr_admin")
}

func TestMemoryStoreOverviewFoldsActionPadding(t *testing.T) {
	storetest.OverviewFoldsActionPadding(t, control.NewMemoryStore(time.Now), "usr_admin")
}

func TestMemoryStoreOverviewFoldsAlgorithmAliases(t *testing.T) {
	storetest.OverviewFoldsAlgorithmAliases(t, control.NewMemoryStore(time.Now), "usr_admin")
}

func TestMemoryStoreRuleOverheadNamesOnlyVisiblePolicies(t *testing.T) {
	store := control.NewMemoryStore(time.Now)
	storetest.RuleOverheadPolicyNames(t, store, "usr_admin", func(applicationID string, policyIDs []string) {
		samples := make([]control.RuleOverheadSample, len(policyIDs))
		for i, id := range policyIDs {
			samples[i] = control.RuleOverheadSample{BucketStart: time.Now(), ApplicationID: applicationID, EnvironmentID: "env_x", PolicyID: id, PolicyVersion: 1, RuleID: "rule", Hook: "sql", Executions: 1, TotalNS: 1}
		}
		if err := store.RecordRuleOverhead(t.Context(), samples); err != nil {
			t.Fatal(err)
		}
	})
}

func memoryTelemetry(store *control.MemoryStore) storetest.Telemetry {
	return storetest.Telemetry{
		Ingest: func(event control.SecurityEvent) error {
			_, err := store.IngestEvent(context.Background(), event)
			return err
		},
		Record: func(samples []control.RuleOverheadSample) error {
			return store.RecordRuleOverhead(context.Background(), samples)
		},
		Report: func(query control.ObservabilityQuery) (control.ObservabilityReport, error) {
			return store.Observability(context.Background(), query)
		},
	}
}

func TestMemoryStoreObservabilityDatasets(t *testing.T) {
	storetest.ObservabilityDatasets(t, memoryTelemetry(control.NewMemoryStore(time.Now)))
}

func TestMemoryStoreObservabilityWindowsCutAtMilliseconds(t *testing.T) {
	storetest.ObservabilityWindowsCutAtMilliseconds(t, memoryTelemetry(control.NewMemoryStore(time.Now)))
}

func TestMemoryStoreObservabilityWindowsBeforeTheEpoch(t *testing.T) {
	storetest.ObservabilityWindowsBeforeTheEpoch(t, memoryTelemetry(control.NewMemoryStore(time.Now)))
}

func TestMemoryStoreDetectionLatencyQuantiles(t *testing.T) {
	storetest.DetectionLatencyQuantiles(t, memoryTelemetry(control.NewMemoryStore(time.Now)))
}

func TestMemoryStoreRuleOverheadRowsAreOrderedCompletely(t *testing.T) {
	storetest.RuleOverheadRowsAreOrderedCompletely(t, memoryTelemetry(control.NewMemoryStore(time.Now)))
}
