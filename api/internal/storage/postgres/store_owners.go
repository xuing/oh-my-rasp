package postgres

import (
	"context"
	"fmt"

	"github.com/ohmyrasp/control-plane/internal/control"
)

// resourceOwnerQueries read the owning application of resources by primary
// key, limited to the store's organization ($2). Environments, agents,
// policies and alert rules of a deleted application are gone, as in the
// memory store; its events stay resolvable in the recycle bin.
var resourceOwnerQueries = map[control.ResourceKind]string{
	control.ResourceEnvironment: `
		SELECT e.id, e.application_id
		FROM environments e JOIN applications a ON a.id = e.application_id
		WHERE e.id = ANY($1::text[]) AND a.organization_id = $2 AND a.deleted_at IS NULL`,
	control.ResourceAgent: `
		SELECT g.id, g.application_id
		FROM agents g JOIN applications a ON a.id = g.application_id
		WHERE g.id = ANY($1::text[]) AND a.organization_id = $2 AND a.deleted_at IS NULL`,
	control.ResourceEvent: `
		SELECT e.id, e.application_id
		FROM event_ingest_outbox e JOIN applications a ON a.id = e.application_id
		WHERE e.id = ANY($1::text[]) AND a.organization_id = $2`,
	control.ResourcePolicy: `
		SELECT p.id, COALESCE(p.application_id, '')
		FROM policies p LEFT JOIN applications a ON a.id = p.application_id
		WHERE p.id = ANY($1::text[]) AND p.organization_id = $2
			AND (p.application_id IS NULL OR a.deleted_at IS NULL)`,
	control.ResourceAlertRule: `
		SELECT r.id, COALESCE(r.application_id, '')
		FROM alert_rules r LEFT JOIN applications a ON a.id = r.application_id
		WHERE r.id = ANY($1::text[]) AND r.organization_id = $2 AND r.deleted_at IS NULL
			AND (r.application_id IS NULL OR a.deleted_at IS NULL)`,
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
