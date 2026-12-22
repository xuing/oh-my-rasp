package installationlock

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/storage/pgtest"
)

func session(t *testing.T, db *sql.DB) *sql.Conn {
	t.Helper()
	conn, err := db.Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func exec(t *testing.T, ctx context.Context, conn *sql.Conn, statement string) {
	t.Helper()
	if _, err := conn.ExecContext(ctx, statement); err != nil {
		t.Fatalf("%s: %v", statement, err)
	}
}

// A holder waits its turn for the time it was given and no longer. Only the
// turn is bounded: once it has the lock, its session waits for other locks as
// long as it takes.
func TestHoldBoundsTheWaitForTheLockAndNothingAfterIt(t *testing.T) {
	const wait = 100 * time.Millisecond
	ctx := t.Context()
	db, _ := pgtest.Schema(t)
	first, second, other := session(t, db), session(t, db), session(t, db)

	release, err := Hold(ctx, first, wait)
	if err != nil {
		t.Fatal(err)
	}
	for name, hold := range map[string]func(context.Context, *sql.Conn, time.Duration) (func(), error){"alone": Hold, "shared": HoldShared} {
		if _, err := hold(ctx, second, wait); !TimedOut(err) {
			t.Fatalf("a second holder, %s, must give up after %s, got %v", name, wait, err)
		}
	}
	release()

	release, err = Hold(ctx, second, wait)
	if err != nil {
		t.Fatalf("the released lock: %v", err)
	}
	defer release()
	exec(t, ctx, other, `CREATE TABLE busy (id INTEGER)`)
	exec(t, ctx, other, `BEGIN; LOCK TABLE busy IN ACCESS EXCLUSIVE MODE`)
	freed := time.AfterFunc(3*wait, func() { _, _ = other.ExecContext(ctx, `COMMIT`) })
	defer freed.Stop()
	exec(t, ctx, second, `SELECT * FROM busy`)
}

// Shared holders run beside each other, and an exclusive one waits for them.
func TestHoldSharedExcludesOnlyAnExclusiveHolder(t *testing.T) {
	const wait = 100 * time.Millisecond
	ctx := t.Context()
	db, _ := pgtest.Schema(t)
	first, second := session(t, db), session(t, db)

	releaseFirst, err := HoldShared(ctx, first, wait)
	if err != nil {
		t.Fatal(err)
	}
	releaseSecond, err := HoldShared(ctx, second, wait)
	if err != nil {
		t.Fatalf("a second shared holder: %v", err)
	}
	releaseSecond()
	if _, err := Hold(ctx, second, wait); !TimedOut(err) {
		t.Fatalf("an exclusive holder beside a shared one must give up, got %v", err)
	}
	releaseFirst()
	release, err := Hold(ctx, second, wait)
	if err != nil {
		t.Fatalf("the released lock: %v", err)
	}
	release()
}
