package postgres

import (
	"context"
	"fmt"

	"github.com/ohmyrasp/control-plane/internal/control"
)

// resourceOwnerQueries read the owning application of resources by primary
// key, limited to the store's organization ($2).
var resourceOwnerQueries = map[control.ResourceKind]string{
	control.ResourceEnvironment: `
		SELECT e.id, e.application_id
		FROM environments e JOIN applications a ON a.id = e.application_id
		WHERE e.id = ANY($1::text[]) AND a.organization_id = $2`,
	control.ResourceAgent: `
		SELECT g.id, g.application_id
		FROM agents g JOIN applications a ON a.id = g.application_id
		WHERE g.id = ANY($1::text[]) AND a.organization_id = $2`,
	control.ResourceEvent: `
		SELECT e.id, e.application_id
		FROM event_ingest_outbox e JOIN applications a ON a.id = e.application_id
		WHERE e.id = ANY($1::text[]) AND a.organization_id = $2`,
	control.ResourcePolicy: `
		SELECT id, COALESCE(application_id, '')
		FROM policies
		WHERE id = ANY($1::text[]) AND organization_id = $2`,
	control.ResourceAlertRule: `
		SELECT id, COALESCE(application_id, '')
		FROM alert_rules
		WHERE id = ANY($1::text[]) AND organization_id = $2`,
}

// ResourceOwners implements control.Store.
func (s *Store) ResourceOwners(ctx context.Context, kind control.ResourceKind, ids []string) (map[string]string, error) {
	query, ok := resourceOwnerQueries[kind]
	if !ok {
		return nil, fmt.Errorf("unknown resource kind %q", kind)
	}
	owners := make(map[string]string, len(ids))
	if len(ids) == 0 {
		return owners, nil
	}
	rows, err := s.db.QueryContext(ctx, query, ids, s.organizationID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id, owner string
		if err := rows.Scan(&id, &owner); err != nil {
			return nil, err
		}
		owners[id] = owner
	}
	return owners, rows.Err()
}
