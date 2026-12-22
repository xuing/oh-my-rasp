package postgres

import (
	"database/sql"
	"testing"
)

// blockers lists the backends the backend pid waits for.
func blockers(t *testing.T, db *sql.DB, pid int) []int {
	t.Helper()
	var ids []int
	rows, err := db.QueryContext(t.Context(), `SELECT unnest(pg_blocking_pids($1))`, pid)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var id int
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return ids
}
