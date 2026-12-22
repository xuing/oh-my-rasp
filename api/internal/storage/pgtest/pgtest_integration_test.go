package pgtest

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"strings"
	"testing"
)

// A template is built once and copied from then on, each copy is its test's
// own, and a build that failed leaves nothing a later clone would copy.
func TestCloneCopiesWhatOneCompleteBuildLeft(t *testing.T) {
	name := "template_test_" + strings.ToLower(rand.Text())
	server := Empty(t)
	t.Cleanup(func() {
		for _, statement := range []string{`ALTER DATABASE ` + name + ` IS_TEMPLATE false`, dropDatabase(name)} {
			if _, err := server.ExecContext(context.Background(), statement); err != nil {
				t.Errorf("%s: %v", statement, err)
			}
		}
	})
	builds := 0
	build := func(ctx context.Context, db *sql.DB) error {
		builds++
		if _, err := db.ExecContext(ctx, `CREATE TABLE kept (id INT)`); err != nil {
			return err
		}
		if builds == 1 {
			return errors.New("cut off")
		}
		return nil
	}
	if err := ensureTemplate(t, name, build); err == nil {
		t.Fatal("a build that failed must be reported")
	}
	first, second := Clone(t, name, build), Clone(t, name, build)
	if builds != 2 {
		t.Fatalf("the template was built %d times, want once after the build that failed", builds)
	}
	if _, err := first.ExecContext(t.Context(), `INSERT INTO kept VALUES (1)`); err != nil {
		t.Fatal(err)
	}
	var own, other int
	if err := Reopen(t, first).QueryRowContext(t.Context(), `SELECT count(*) FROM kept`).Scan(&own); err != nil {
		t.Fatal(err)
	}
	if err := second.QueryRowContext(t.Context(), `SELECT count(*) FROM kept`).Scan(&other); err != nil {
		t.Fatal(err)
	}
	if own != 1 || other != 0 {
		t.Fatalf("the first clone holds %d rows and the second %d, want 1 and 0", own, other)
	}
}
