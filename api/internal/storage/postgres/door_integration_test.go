package postgres

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/httpapi"
	"github.com/ohmyrasp/control-plane/internal/storage/installationlock"
	"github.com/ohmyrasp/control-plane/internal/storage/migrations"
)

// These tests hold the installation lock from the outside, park one request
// behind it, change what the request was admitted on, and assert what the
// client is answered and what was written. Each proves one rule of door.go.

// on is the fixture's requests served by another handle of the same store.
func (f edgeFixture) on(store control.Store) edgeFixture {
	f.handler = httpapi.NewServer(store, slog.New(slog.NewTextHandler(io.Discard, nil))).Routes()
	return f
}

func (f edgeFixture) createEnvironment(as map[string]string, name string) *httptest.ResponseRecorder {
	return f.serve(http.MethodPost, "/api/v1/applications/"+f.app.ID+"/environments", as, `{"name":"`+name+`","kind":"test"}`)
}

func (f edgeFixture) heartbeat(status string) *httptest.ResponseRecorder {
	return f.serve(http.MethodPost, "/api/v1/agents/"+f.agentID+"/heartbeat", f.agentHeaders(f.app.Secret), `{"status":"`+status+`"}`)
}

// served starts a request that is expected to wait on a lock and delivers
// its answer.
func served(request func() *httptest.ResponseRecorder) chan *httptest.ResponseRecorder {
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- request() }()
	return done
}

func count(t *testing.T, store *Store, query string, args ...any) int {
	t.Helper()
	var n int
	if err := store.db.QueryRowContext(t.Context(), query, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func requireAnswer(t *testing.T, what string, rec *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	var body struct{ Error string }
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	if rec.Code != status || (code != "" && body.Error != code) {
		t.Fatalf("%s: got %d %s, want %d %q", what, rec.Code, rec.Body.String(), status, code)
	}
}

// A console write is decided on the account as it is once the write has the
// lock, not as it was when the request arrived: whatever an administrator
// took away while the write waited, the write does not happen.
func TestAConsoleWriteIsDecidedOnTheAccountAsItIsUnderTheLock(t *testing.T) {
	for _, tc := range []struct {
		name    string
		change  string
		status  int
		code    string
		audited int
	}{
		{"the session was revoked", `UPDATE sessions SET revoked_at = now() WHERE user_id = $1`, http.StatusUnauthorized, "unauthorized", 0},
		{"the user was disabled", `UPDATE users SET disabled_at = now() WHERE id = $1`, http.StatusUnauthorized, "unauthorized", 0},
		{"the role was taken away", `UPDATE users SET roles = '{viewer}' WHERE id = $1`, http.StatusForbidden, "forbidden", 1},
		{"the application was taken away", `DELETE FROM user_application_scopes WHERE user_id = $1`, http.StatusForbidden, "forbidden", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store, _ := openScratchStore(t)
			f := newEdgeFixture(t, store)
			w := newWorker(t, store)
			environments := count(t, store, `SELECT count(*) FROM environments WHERE application_id = $1`, f.app.ID)

			holder := holdInstallation(t, store)
			holder.exec(t, tc.change, f.scoped.User.ID)
			write := served(func() *httptest.ResponseRecorder { return f.on(w.Store).createEnvironment(session(f.scoped), "late") })
			requireBlocked(t, store, "the write", holder, w, write)
			holder.release(t)

			requireAnswer(t, "the write", requireFinished(t, "the write", write), tc.status, tc.code)
			if got := count(t, store, `SELECT count(*) FROM environments WHERE application_id = $1`, f.app.ID); got != environments {
				t.Fatalf("the refused write left %d environments, want %d", got, environments)
			}
			if got := count(t, store, `SELECT count(*) FROM audit_logs WHERE action = 'access.denied' AND actor_id = $1`, f.scoped.User.ID); got != tc.audited {
				t.Fatalf("%d refusals were audited, want %d", got, tc.audited)
			}
		})
	}
}

// An agent's write that authenticated with a secret rotated while it waited
// is refused: nothing admitted before a rotation writes after it.
func TestAnAgentWriteAdmittedBeforeARotationDoesNotLandAfterIt(t *testing.T) {
	store, _ := openScratchStore(t)
	f := newEdgeFixture(t, store)
	w := newWorker(t, store)

	holder := holdInstallation(t, store)
	holder.exec(t, `UPDATE applications SET secret_version = secret_version + 1 WHERE id = $1`, f.app.ID)
	beat := served(func() *httptest.ResponseRecorder { return f.on(w.Store).heartbeat("degraded") })
	requireBlocked(t, store, "the heartbeat", holder, w, beat)
	holder.release(t)

	requireAnswer(t, "the heartbeat", requireFinished(t, "the heartbeat", beat), http.StatusUnauthorized, "")
	if got := count(t, store, `SELECT count(*) FROM agents WHERE id = $1 AND status = 'degraded'`, f.agentID); got != 0 {
		t.Fatal("the heartbeat of a rotated secret was written")
	}
}

// Agents and workers hold the installation lock shared: they run beside each
// other, and a console change waits for them.
func TestAgentsAndWorkersRunBesideEachOtherAndAConsoleChangeWaitsForThem(t *testing.T) {
	store, _ := openScratchStore(t)
	f := newEdgeFixture(t, store)
	w := newWorker(t, store)

	job := shareInstallation(t, store)
	requireAnswer(t, "a heartbeat beside a job", f.heartbeat("degraded"), http.StatusOK, "")
	change := served(func() *httptest.ResponseRecorder {
		return f.on(w.Store).createEnvironment(session(f.admin), "after-the-job")
	})
	requireBlocked(t, store, "the console change", job, w, change)
	job.release(t)
	requireAnswer(t, "the console change", requireFinished(t, "the console change", change), http.StatusCreated, "")
}

// An upgrade never runs beside a writer: it waits for every write that has
// begun, of a console, an agent or a worker, and while it runs a write waits
// its turn and answers "unavailable", which a client retries. The stopped
// writer is enforced, whatever the operator's procedure forgot.
func TestAnUpgradeAndAWriterExcludeEachOther(t *testing.T) {
	store, _ := openScratchStore(t)
	f := newEdgeFixture(t, store)
	w := newWorker(t, store)

	// The worker has one connection, so the upgrade runs whole on the one it
	// holds the lock on.
	writer := shareInstallation(t, store)
	upgrade := pending(func() error {
		return migrations.Upgrade(t.Context(), migrations.Stores{Postgres: w.db})
	})
	requireBlocked(t, store, "the upgrade", writer, w, upgrade)
	writer.release(t)
	if err := requireFinished(t, "the upgrade", upgrade); err != nil {
		t.Fatalf("the upgrade after the writer: %v", err)
	}

	impatient := *store
	impatient.lockWait = 50 * time.Millisecond
	conn := must(w.db.Conn(t.Context()))
	defer conn.Close()
	finish, err := installationlock.Hold(t.Context(), conn, time.Minute) // as Upgrade holds it
	if err != nil {
		t.Fatal(err)
	}
	requireAnswer(t, "a console change during an upgrade", f.on(&impatient).createEnvironment(session(f.admin), "retried"), http.StatusServiceUnavailable, "unavailable")
	requireAnswer(t, "a heartbeat during an upgrade", f.on(&impatient).heartbeat("degraded"), http.StatusServiceUnavailable, "")
	finish()
	requireAnswer(t, "the retry", f.on(&impatient).createEnvironment(session(f.admin), "retried"), http.StatusCreated, "")
}

// slowAnalytics is analytics storage that records telemetry once it is let,
// as a ClickHouse that is slow or down.
type slowAnalytics struct {
	captureAnalytics
	arrived chan []control.RuleOverheadSample
	proceed chan struct{}
}

func (a *slowAnalytics) RecordRuleOverheads(_ context.Context, samples []control.RuleOverheadSample) error {
	a.arrived <- samples
	<-a.proceed
	return nil
}

func (f edgeFixture) telemetry(secret string) *httptest.ResponseRecorder {
	return f.serve(http.MethodPost, "/api/v1/telemetry/rule-overhead", f.agentHeaders(secret), `{"application_id":"`+f.app.ID+`","environment_id":"`+f.environmentID+`",
		"agent_id":"`+f.agentID+`","samples":[{"rule_id":"sql_regex","hook":"sql","executions":100,"total_ns":5000000}]}`)
}

// Telemetry goes to ClickHouse alone, and is admitted like an agent's every
// other write: none begins during an upgrade or after its secret was rotated.
// The write itself holds no lock, so ClickHouse, however slow, delays no
// console change.
func TestTelemetryIsAdmittedAsAnAgentWriteAndHoldsNoLock(t *testing.T) {
	store, _ := openScratchStore(t)
	analytics := &slowAnalytics{arrived: make(chan []control.RuleOverheadSample, 1), proceed: make(chan struct{})}
	store.WithEventAnalytics(analytics)
	answer := sync.OnceFunc(func() { close(analytics.proceed) })
	defer answer()
	f := newEdgeFixture(t, store)
	impatient := *store
	impatient.lockWait = 50 * time.Millisecond
	written := func() int {
		return count(t, store, `SELECT (SELECT count(*) FROM event_ingest_outbox) + (SELECT count(*) FROM audit_logs)`)
	}

	before := written()
	sent := served(func() *httptest.ResponseRecorder { return f.telemetry(f.app.Secret) })
	select {
	case samples := <-analytics.arrived:
		if len(samples) != 1 || samples[0].ApplicationID != f.app.ID || samples[0].Executions != 100 || samples[0].TotalNS != 5_000_000 {
			t.Fatalf("analytics received %+v", samples)
		}
	case rec := <-sent:
		t.Fatalf("telemetry was answered %d %s before analytics had it", rec.Code, rec.Body.String())
	}
	if got := written(); got != before {
		t.Fatalf("telemetry wrote %d rows to the event and audit records", got-before)
	}
	requireAnswer(t, "a console change beside a slow telemetry write", f.on(&impatient).createEnvironment(session(f.admin), "beside"), http.StatusCreated, "")
	answer()
	requireAnswer(t, "the telemetry", requireFinished(t, "the telemetry", sent), http.StatusAccepted, "")

	upgrade := holdInstallation(t, store)
	requireAnswer(t, "telemetry during an upgrade", f.on(&impatient).telemetry(f.app.Secret), http.StatusServiceUnavailable, "")
	upgrade.release(t)

	w := newWorker(t, store)
	rotation := holdInstallation(t, store)
	rotation.exec(t, `UPDATE applications SET secret_version = secret_version + 1 WHERE id = $1`, f.app.ID)
	late := served(func() *httptest.ResponseRecorder { return f.on(w.Store).telemetry(f.app.Secret) })
	requireBlocked(t, store, "telemetry admitted before a rotation", rotation, w, late)
	rotation.release(t)
	requireAnswer(t, "telemetry admitted before a rotation", requireFinished(t, "the telemetry", late), http.StatusUnauthorized, "")
	select {
	case samples := <-analytics.arrived:
		t.Fatalf("refused telemetry reached analytics: %+v", samples)
	default:
	}
}

// A write that cannot get its turn within the lock wait answers
// "unavailable", which a client retries, and holds nothing.
func TestAWriteThatCannotGetItsTurnAnswersUnavailable(t *testing.T) {
	store, _ := openScratchStore(t)
	f := newEdgeFixture(t, store)
	impatient := *store
	impatient.lockWait = 50 * time.Millisecond

	holder := holdInstallation(t, store)
	requireAnswer(t, "a console change", f.on(&impatient).createEnvironment(session(f.admin), "retried"), http.StatusServiceUnavailable, "unavailable")
	requireAnswer(t, "a heartbeat", f.on(&impatient).heartbeat("degraded"), http.StatusServiceUnavailable, "")
	holder.release(t)
	requireAnswer(t, "the retry", f.on(&impatient).createEnvironment(session(f.admin), "retried"), http.StatusCreated, "")
}
