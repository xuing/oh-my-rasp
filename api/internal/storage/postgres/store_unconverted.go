package postgres

import "fmt"

// liveApplicationOf restricts a query on a table that carries application_id
// to applications of the store's organization that are not deleted; the
// organization id is the query's parameter number organizationArg. Only
// store_inventory.go still uses it; it goes when that file moves onto the
// door.
func liveApplicationOf(table string, organizationArg int) string {
	return fmt.Sprintf("EXISTS (SELECT 1 FROM applications live WHERE live.id = %s.application_id AND live.organization_id = $%d AND live.deleted_at IS NULL)", table, organizationArg)
}
