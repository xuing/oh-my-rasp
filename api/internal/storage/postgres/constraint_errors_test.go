package postgres

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/ohmyrasp/control-plane/internal/control"
)

func TestMapConstraintErrorReportsDomainErrorsWithoutDriverText(t *testing.T) {
	violation := func(code, constraint, table string) error {
		return fmt.Errorf("insert: %w", &pgconn.PgError{
			Code: code, ConstraintName: constraint, TableName: table,
			Message: fmt.Sprintf("duplicate key value violates unique constraint %q", constraint),
		})
	}
	for _, tc := range []struct {
		name    string
		err     error
		want    error
		message string
	}{
		{"application name", violation("23505", "idx_applications_organization_name_active", "applications"), control.ErrApplicationNameTaken, control.ErrApplicationNameTaken.Message},
		{"environment name", violation("23505", "environments_application_id_name_key", "environments"), control.ErrEnvironmentNameTaken, control.ErrEnvironmentNameTaken.Message},
		{"policy name", violation("23505", "policies_organization_id_name_key", "policies"), control.ErrPolicyNameTaken, control.ErrPolicyNameTaken.Message},
		{"user email", violation("23505", "users_email_key", "users"), control.ErrUserEmailTaken, control.ErrUserEmailTaken.Message},
		{"other unique constraint", violation("23505", "dependency_inventory_pkey", "dependency_inventory"), control.ConflictError{Resource: "dependency_inventory", Message: "This record already exists."}, "This record already exists."},
		{"foreign key", violation("23503", "agents_environment_id_fkey", "agents"), control.ErrInvalid, "invalid: the request refers to a record that does not exist"},
		{"check constraint", violation("23514", "events_severity_check", "events"), control.ErrInvalid, "invalid: the request contains a value that is not allowed"},
		{"agent status", violation("23514", "agents_status_check", "agents"), control.ErrInvalid, control.ErrReportedStatus.Error()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := mapConstraintError(tc.err)
			if conflict, ok := tc.want.(control.ConflictError); ok {
				var gotConflict control.ConflictError
				if !errors.As(got, &gotConflict) || gotConflict != conflict {
					t.Fatalf("expected %#v, got %#v", conflict, got)
				}
			} else if !errors.Is(got, tc.want) {
				t.Fatalf("expected %v, got %v", tc.want, got)
			}
			if got.Error() != tc.message {
				t.Fatalf("expected message %q, got %q", tc.message, got.Error())
			}
			if strings.Contains(got.Error(), "violates") || strings.Contains(got.Error(), "_key") {
				t.Fatalf("driver text leaked: %q", got.Error())
			}
		})
	}

	var status control.ValidationError
	if !errors.As(mapConstraintError(violation("23514", "agents_status_check", "agents")), &status) || len(status.Fields) != 1 || status.Fields[0].Path != "/status" {
		t.Fatalf("a refused agent status must name /status, got %#v", status)
	}

	other := &pgconn.PgError{Code: "40001", Message: "could not serialize access"}
	if got := mapConstraintError(other); got != other {
		t.Fatalf("errors other than integrity violations must pass through, got %v", got)
	}
	plain := errors.New("connection reset")
	if got := mapConstraintError(plain); got != plain {
		t.Fatalf("non-driver errors must pass through, got %v", got)
	}
}
