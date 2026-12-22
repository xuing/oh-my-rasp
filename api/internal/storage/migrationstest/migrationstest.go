// Package migrationstest gives a test the database of an installation at this
// build's schema, still to be seeded.
package migrationstest

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"io"
	"testing"

	"github.com/ohmyrasp/control-plane/internal/storage/migrations"
	"github.com/ohmyrasp/control-plane/internal/storage/pgtest"
)

// Open returns a migrated database of the test's own. The migrations run once
// for each content they have; every test copies the result.
func Open(t testing.TB) *sql.DB {
	t.Helper()
	all, err := migrations.List(migrations.Postgres)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.New()
	for _, migration := range all {
		_, _ = io.WriteString(digest, migration.Name+migration.Checksum)
	}
	return pgtest.Clone(t, "migrated_"+hex.EncodeToString(digest.Sum(nil)[:8]), func(ctx context.Context, db *sql.DB) error {
		return migrations.Upgrade(ctx, migrations.Stores{Postgres: db})
	})
}
