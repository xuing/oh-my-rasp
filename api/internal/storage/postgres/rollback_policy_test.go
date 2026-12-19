package postgres

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
)

type rollbackCaptureDriver struct {
	mu       sync.Mutex
	executed []string
}

func (d *rollbackCaptureDriver) Open(_ string) (driver.Conn, error) {
	return &rollbackCaptureConn{drv: d}, nil
}

type rollbackCaptureConn struct {
	drv        *rollbackCaptureDriver
	queryCount int
}

func (c *rollbackCaptureConn) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("not implemented")
}
func (c *rollbackCaptureConn) Close() error              { return nil }
func (c *rollbackCaptureConn) Begin() (driver.Tx, error) { return &rollbackCaptureTx{}, nil }
func (c *rollbackCaptureConn) BeginTx(context.Context, driver.TxOptions) (driver.Tx, error) {
	return &rollbackCaptureTx{}, nil
}

func (c *rollbackCaptureConn) QueryContext(_ context.Context, _ string, _ []driver.NamedValue) (driver.Rows, error) {
	c.queryCount++
	switch c.queryCount {
	case 1:
		return &singleIntRows{val: 2}, nil
	case 2:
		return &singleIntRows{val: 1, withRules: true}, nil
	default:
		return nil, errors.New("stop after updates")
	}
}

func (c *rollbackCaptureConn) ExecContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Result, error) {
	c.drv.mu.Lock()
	c.drv.executed = append(c.drv.executed, query)
	c.drv.mu.Unlock()
	if strings.Contains(query, "UPDATE applications") {
		return nil, errStopRollbackCapture
	}
	return driver.RowsAffected(1), nil
}

type rollbackCaptureTx struct{}

func (rollbackCaptureTx) Commit() error   { return nil }
func (rollbackCaptureTx) Rollback() error { return nil }

type singleIntRows struct {
	withRules bool
	val       int64
	done      bool
}

func (r *singleIntRows) Columns() []string {
	if r.withRules {
		return []string{"version", "rules"}
	}
	return []string{"version"}
}
func (r *singleIntRows) Close() error { return nil }
func (r *singleIntRows) Next(dest []driver.Value) error {
	if r.done {
		return io.EOF
	}
	r.done = true
	dest[0] = r.val
	if r.withRules {
		dest[1] = []byte("[]")
	}
	return nil
}

var (
	errStopRollbackCapture = errors.New("stop capture")
	registerRollbackDriver sync.Once
	capturedRollbackDriver = &rollbackCaptureDriver{}
)

func TestStoreRollbackPolicyScopesAgentUpdateQuery(t *testing.T) {
	registerRollbackDriver.Do(func() {
		sql.Register("rollback-capture-test", capturedRollbackDriver)
	})
	capturedRollbackDriver.mu.Lock()
	capturedRollbackDriver.executed = nil
	capturedRollbackDriver.mu.Unlock()

	db, err := sql.Open("rollback-capture-test", "")
	if err != nil {
		t.Fatalf("open fake db: %v", err)
	}
	defer db.Close()

	store := NewStore(db, func() time.Time { return time.Unix(1700000000, 0).UTC() })
	_, err = store.RollbackPolicy(context.Background(), "usr_admin", "pol_a")
	if !errors.Is(err, errStopRollbackCapture) {
		t.Fatalf("expected stop sentinel error, got %v", err)
	}

	capturedRollbackDriver.mu.Lock()
	defer capturedRollbackDriver.mu.Unlock()
	var foundAgentUpdate bool
	for _, query := range capturedRollbackDriver.executed {
		normalized := strings.Join(strings.Fields(strings.ToLower(query)), " ")
		if strings.HasPrefix(normalized, "update agents ") {
			foundAgentUpdate = true
			if !strings.Contains(normalized, "where policy_id = $1") {
				t.Fatalf("UPDATE agents must be scoped by policy_id: %s", normalized)
			}
		}
	}
	if !foundAgentUpdate {
		t.Fatalf("expected UPDATE agents statement, captured: %v", capturedRollbackDriver.executed)
	}
}

func TestStoreOrgWideRolloutScopesAgentUpdateToOrganizationAndOverrides(t *testing.T) {
	registerRollbackDriver.Do(func() {
		sql.Register("rollback-capture-test", capturedRollbackDriver)
	})
	capturedRollbackDriver.mu.Lock()
	capturedRollbackDriver.executed = nil
	capturedRollbackDriver.mu.Unlock()

	db, err := sql.Open("rollback-capture-test", "")
	if err != nil {
		t.Fatalf("open fake db: %v", err)
	}
	defer db.Close()

	tx, err := db.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatalf("begin tx: %v", err)
	}
	defer tx.Rollback()

	store := NewStore(db, func() time.Time { return time.Unix(1700000000, 0).UTC() })
	if err := store.updatePolicyAssignmentScope(context.Background(), tx, "pol_org", control.PolicyRollout{
		Version:       2,
		CanaryPercent: 100,
	}); err != nil {
		t.Fatalf("updatePolicyAssignmentScope: %v", err)
	}

	capturedRollbackDriver.mu.Lock()
	defer capturedRollbackDriver.mu.Unlock()
	var foundAgentUpdate bool
	for _, query := range capturedRollbackDriver.executed {
		normalized := strings.Join(strings.Fields(strings.ToLower(query)), " ")
		if strings.HasPrefix(normalized, "update agents ") {
			foundAgentUpdate = true
			for _, want := range []string{
				"from applications as app",
				"app.organization_id = $4",
				"app.policy_id is null",
				"from environments as env",
				"env.id = ag.environment_id",
			} {
				if !strings.Contains(normalized, want) {
					t.Fatalf("org-wide UPDATE agents missing %q: %s", want, normalized)
				}
			}
		}
	}
	if !foundAgentUpdate {
		t.Fatalf("expected UPDATE agents statement, captured: %v", capturedRollbackDriver.executed)
	}
}
