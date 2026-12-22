package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/alerting"
	"github.com/ohmyrasp/control-plane/internal/control"
)

// alertCancellationTakesOnlyWhatNoDispatchHolds checks the one cancellation
// boundary: a delivery no dispatch holds is cancelled by its rule's delete or
// disable and never dispatched, and one a dispatch holds is in flight, left
// to finish and record its outcome. Only the dispatch's own token completes
// it, and only once.
func alertCancellationTakesOnlyWhatNoDispatchHolds(t *testing.T, h alertHarness) {
	t.Helper()
	ctx := t.Context()
	store := h.Store
	f := newAlertFixture(t, h)
	first := f.rule(f.app.ID, "First", "hook == first")
	second := f.rule(f.app.ID, "Second", "hook == second")
	f.fireHook("first", "high")
	f.fireHook("second", "high")
	firstID, secondID := f.delivery(first.ID).ID, f.delivery(second.ID).ID
	dispatched, found, err := store.DispatchAlertDelivery(ctx, control.AlertDispatch{Token: "worker-a", Lease: time.Minute, MaxAttempts: 5})
	if err != nil || !found || dispatched.ID != firstID || dispatched.ClaimedBy != "worker-a" || dispatched.Attempts != 1 {
		t.Fatalf("the oldest delivery is dispatched, its attempt counted: %+v %v %v", dispatched, found, err)
	}

	if err := store.DeleteAlertRule(h.Admin.In(ctx), second.ID); err != nil {
		t.Fatalf("delete the second rule while the first is in flight: %v", err)
	}
	f.disable(first.ID)
	if again := dispatchAs(t, store, "worker-b", time.Minute); len(again) != 0 {
		t.Fatalf("neither the one in flight nor the cancelled one is dispatched again: %s", brief(again))
	}
	if got := f.delivery(first.ID); got.Status != "queued" {
		t.Fatalf("a delivery in flight survives its rule's disable, got %s", got.Status)
	}
	for _, status := range []string{"delivered", "queued"} {
		if _, err := store.CompleteAlertDelivery(ctx, "worker-a", secondID, status, "", 0); !errors.Is(err, control.ErrLeaseLost) {
			t.Fatalf("completing a cancelled delivery as %s is refused, got %v", status, err)
		}
	}
	if _, err := store.CompleteAlertDelivery(ctx, "worker-b", firstID, "delivered", "", 0); !errors.Is(err, control.ErrLeaseLost) {
		t.Fatalf("another token cannot complete the dispatch, got %v", err)
	}
	if _, err := store.CompleteAlertDelivery(ctx, "worker-a", firstID, "delivered", "", 0); err != nil {
		t.Fatalf("the send completes and records its outcome: %v", err)
	}
	if _, err := store.CompleteAlertDelivery(ctx, "worker-a", firstID, "delivered", "", 0); !errors.Is(err, control.ErrLeaseLost) {
		t.Fatalf("a dispatch completes once, got %v", err)
	}
	if got, cancelled := f.delivery(first.ID), f.delivery(second.ID); got.Status != "delivered" || cancelled.Status != "cancelled" || cancelled.Attempts != 0 {
		t.Fatalf("expected delivered, and cancelled with no attempt, got %s", brief([]control.AlertDelivery{got, cancelled}))
	}
}

// alertDispatchHoldsUntilItsLeaseRunsOut checks that a dispatch holds its
// delivery until its lease runs out on the store's clock, and then another
// dispatch may take it over, counting another attempt: the first dispatch
// can no longer record an outcome. A dispatch whose lease ran out that no one
// took over still records its outcome, since its send was the only one.
func alertDispatchHoldsUntilItsLeaseRunsOut(t *testing.T, h alertHarness) {
	t.Helper()
	ctx := t.Context()
	store := h.Store
	f := newAlertFixture(t, h)
	rule := f.rule(f.app.ID, "Taken over", "true")
	f.fire("high")
	id := f.delivery(rule.ID).ID
	if first := dispatchAs(t, store, "worker-a", time.Minute); len(first) != 1 || first[0].LeaseUntil == nil {
		t.Fatalf("worker-a dispatches the delivery under a lease: %+v", first)
	}
	h.Elapse(t, time.Minute-time.Second)
	if got := dispatchAs(t, store, "worker-b", time.Minute); len(got) != 0 {
		t.Fatalf("a second before the lease runs out, the dispatch is not taken over: %s", brief(got))
	}
	h.Elapse(t, 2*time.Second)
	if got := dispatchAs(t, store, "worker-b", time.Minute); len(got) != 1 || got[0].ID != id || got[0].ClaimedBy != "worker-b" || got[0].Attempts != 2 {
		t.Fatalf("a second after, worker-b takes it over with a second attempt: %+v", got)
	}
	if _, err := store.CompleteAlertDelivery(ctx, "worker-a", id, "delivered", "", 0); !errors.Is(err, control.ErrLeaseLost) {
		t.Fatalf("the first dispatch can no longer record an outcome, got %v", err)
	}
	h.Elapse(t, 2*time.Minute)
	if got, err := store.CompleteAlertDelivery(ctx, "worker-b", id, "delivered", "", 0); err != nil || got.Status != "delivered" || got.Attempts != 2 {
		t.Fatalf("a send that outlived its lease, which no one took over, records its outcome: %+v %v", got, err)
	}
}

// alertRetryWaitsOnTheStoreClock checks that a retry becomes due when its
// delay has passed on the store's clock, and not before.
func alertRetryWaitsOnTheStoreClock(t *testing.T, h alertHarness) {
	t.Helper()
	store := h.Store
	f := newAlertFixture(t, h)
	rule := f.rule(f.app.ID, "Retried", "true")
	f.fire("high")
	id := f.delivery(rule.ID).ID
	dispatchAs(t, store, "worker-a", time.Minute)
	got, err := store.CompleteAlertDelivery(t.Context(), "worker-a", id, "queued", "the target answered HTTP 503", 5*time.Minute)
	if err != nil || got.Status != "queued" || got.Attempts != 1 || got.NextAttemptAt == nil {
		t.Fatalf("the failure queues a retry: %#v %v", got, err)
	}
	h.Elapse(t, 4*time.Minute)
	if dispatched := dispatchAs(t, store, "worker-b", time.Minute); len(dispatched) != 0 {
		t.Fatalf("a retry is not due before its delay: %s", brief(dispatched))
	}
	h.Elapse(t, 2*time.Minute)
	if dispatched := dispatchAs(t, store, "worker-b", time.Minute); len(dispatched) != 1 || dispatched[0].ID != id || dispatched[0].Attempts != 2 {
		t.Fatalf("the retry is due once its delay passed, as the second attempt: %+v", dispatched)
	}
}

// alertSendThatFailsAfterItsActivationEndedIsCancelled checks the send that
// was in flight when its rule was disabled: whether the worker asks for a
// retry or gives up, the send ends cancelled with its attempt and its real
// error, and nothing is sent once the rule is enabled again, even when the
// rule was enabled again before the send ended.
func alertSendThatFailsAfterItsActivationEndedIsCancelled(t *testing.T, h alertHarness) {
	t.Helper()
	const reason = "the https target hooks.example.test did not answer in time"
	store := h.Store
	for _, outcome := range []string{"queued", "failed"} {
		for _, enabledFirst := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, enabled again before it ended: %v", outcome, enabledFirst), func(t *testing.T) {
				f := newAlertFixture(t, h)
				rule := f.rule(f.app.ID, "Flaky", "true")
				f.fire("high")
				id := f.delivery(rule.ID).ID
				dispatchAs(t, store, "worker-a", time.Minute)
				f.disable(rule.ID)
				if enabledFirst {
					f.enable(rule.ID)
				}
				got, err := store.CompleteAlertDelivery(t.Context(), "worker-a", id, outcome, reason, time.Second)
				if err != nil || got.Status != "cancelled" || got.Attempts != 1 || got.LastError != reason || got.NextAttemptAt != nil {
					t.Fatalf("the failed send is cancelled, not retried, and keeps its attempt and error: %#v %v", got, err)
				}
				if !enabledFirst {
					f.enable(rule.ID)
				}
				h.Elapse(t, time.Hour)
				if dispatched := dispatchAs(t, store, "worker-b", time.Minute); len(dispatched) != 0 {
					t.Fatalf("nothing queued before the disable is sent after enabling: %s", brief(dispatched))
				}
				if got := f.delivery(rule.ID); got.Status != "cancelled" || got.Attempts != 1 || got.LastError != reason {
					t.Fatalf("the delivery stays cancelled with its attempt and error: %#v", got)
				}
			})
		}
	}
}

// alertDispatchHandsOutTheOldestFirst checks that dispatches take deliveries
// in the order they were created. Eight deliveries with random IDs leave one
// chance in 40320 that another order passes.
func alertDispatchHandsOutTheOldestFirst(t *testing.T, h alertHarness) {
	t.Helper()
	f := newAlertFixture(t, h)
	rule := f.rule(f.app.ID, "Ordered", "true")
	const deliveries = 8
	for range deliveries {
		f.fire("high")
	}
	var want []string
	for _, delivery := range f.deliveries(control.AlertDeliveryQuery{RuleID: rule.ID}) {
		want = append([]string{delivery.ID}, want...)
	}
	var got []string
	for _, delivery := range dispatchAs(t, h.Store, "worker-a", time.Minute) {
		got = append(got, delivery.ID)
	}
	if len(want) != deliveries || !slices.Equal(got, want) {
		t.Fatalf("dispatches take the oldest first:\n got %v\nwant %v", got, want)
	}
}

// alertCompletionRecordsTheWorkersErrorAsSanitized checks that an error
// recorded with a completion reads back as the worker's own wording, which
// readers who may not see the target are shown, whatever the outcome.
func alertCompletionRecordsTheWorkersErrorAsSanitized(t *testing.T, h alertHarness) {
	t.Helper()
	store := h.Store
	f := newAlertFixture(t, h)
	rule := f.rule(f.app.ID, "Worded", "true")
	f.fire("high")
	id := f.delivery(rule.ID).ID
	for i, outcome := range []string{"queued", "failed"} {
		reason := fmt.Sprintf("the https target hooks.example.test answered HTTP 50%d", i)
		dispatchAs(t, store, "worker-a", time.Minute)
		completed, err := store.CompleteAlertDelivery(t.Context(), "worker-a", id, outcome, reason, 0)
		if err != nil || completed.LastError != reason || !completed.LastErrorSanitized {
			t.Fatalf("%s: the completion returns its error as sanitized: %#v %v", outcome, completed, err)
		}
		if listed := f.delivery(rule.ID); listed.Status != outcome || listed.LastError != reason || !listed.LastErrorSanitized {
			t.Fatalf("%s: the delivery lists its error as sanitized: %#v", outcome, listed)
		}
	}
}

// alertWorkerFailureAfterADisableEndsCancelled runs the delivery worker
// against a webhook that answers only after the rule was disabled. A failure
// the worker gives up on at once (HTTP 400) and one on the last attempt it
// allows (HTTP 503) both end cancelled, with the attempt and its error.
func alertWorkerFailureAfterADisableEndsCancelled(t *testing.T, h alertHarness) {
	t.Helper()
	for name, answer := range map[string]int{"a permanent failure": http.StatusBadRequest, "the last allowed attempt": http.StatusServiceUnavailable} {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			f := newAlertFixture(t, h)
			var once sync.Once
			reached, release := make(chan struct{}), make(chan struct{})
			webhook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				once.Do(func() { close(reached) })
				<-release
				w.WriteHeader(answer)
			}))
			defer webhook.Close()
			rule, err := h.Store.CreateAlertRule(h.Admin.In(ctx), control.AlertRule{
				ApplicationID: f.app.ID, Name: name, Enabled: true, EventType: "attack", Severity: "high", Target: webhook.URL,
			})
			if err != nil {
				t.Fatal(err)
			}
			f.fire("high")
			worker := newAlertWorker(t, h.Store, alerting.Options{AllowPrivateTargets: true, MaxAttempts: 1})
			done := make(chan error, 1)
			go func() {
				_, err := worker.ProcessOnce(ctx)
				done <- err
			}()
			select {
			case <-reached:
			case <-time.After(10 * time.Second):
				close(release)
				t.Fatal("the worker never reached the webhook")
			}
			f.disable(rule.ID)
			close(release)
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			want := fmt.Sprintf("the http target %s answered HTTP %d", strings.TrimPrefix(webhook.URL, "http://"), answer)
			if got := f.delivery(rule.ID); got.Status != "cancelled" || got.Attempts != 1 || got.LastError != want {
				t.Fatalf("the send ends cancelled with its attempt and error %q: %#v", want, got)
			}
		})
	}
}

// alertSendLostDuringADisableIsNotRepeatedAfterReenabling checks a worker that
// dies while sending, as its rule is disabled: once the lease runs out and the
// rule is enabled again, the delivery is cancelled, not sent a second time.
// The lost send keeps its attempt, since it may have reached the target.
func alertSendLostDuringADisableIsNotRepeatedAfterReenabling(t *testing.T, h alertHarness) {
	t.Helper()
	store := h.Store
	f := newAlertFixture(t, h)
	rule := f.rule(f.app.ID, "Interrupted", "true")
	f.fire("high")
	id := f.delivery(rule.ID).ID
	dispatchAs(t, store, "worker-a", time.Minute)
	f.disable(rule.ID)
	h.Elapse(t, time.Hour)
	f.enable(rule.ID)
	if dispatched := dispatchAs(t, store, "worker-b", time.Minute); len(dispatched) != 0 {
		t.Fatalf("a delivery queued before the disable is not sent again: %s", brief(dispatched))
	}
	if got := f.delivery(rule.ID); got.Status != "cancelled" || got.Attempts != 1 {
		t.Fatalf("the dispatch cancels it instead, keeping the lost attempt: %#v", got)
	}
	if _, err := store.CompleteAlertDelivery(t.Context(), "worker-a", id, "delivered", "", 0); !errors.Is(err, control.ErrLeaseLost) {
		t.Fatalf("the dead worker's late completion is refused, got %v", err)
	}
}

// alertWorkerDyingAfterTheTargetAnsweredSendsAgain runs a worker that dies
// after its target answered and before the outcome was recorded. Once the
// lease runs out the next worker sends the delivery again, under the same
// delivery id, so a target can tell the two apart; when that send would be
// past the attempt limit the delivery fails instead, and the target is not
// called again.
func alertWorkerDyingAfterTheTargetAnsweredSendsAgain(t *testing.T, h alertHarness) {
	t.Helper()
	for name, maxAttempts := range map[string]int{"attempts left": 2, "attempts spent": 1} {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			f := newAlertFixture(t, h)
			var mu sync.Mutex
			var received []string
			webhook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var payload map[string]any
				_ = json.NewDecoder(r.Body).Decode(&payload)
				mu.Lock()
				received = append(received, fmt.Sprint(payload["id"]))
				mu.Unlock()
				w.WriteHeader(http.StatusAccepted)
			}))
			defer webhook.Close()
			rule, err := h.Store.CreateAlertRule(h.Admin.In(ctx), control.AlertRule{
				ApplicationID: f.app.ID, Name: name, Enabled: true, EventType: "attack", Severity: "high", Target: webhook.URL,
			})
			if err != nil {
				t.Fatal(err)
			}
			f.fire("high")
			id := f.delivery(rule.ID).ID
			options := alerting.Options{AllowPrivateTargets: true, MaxAttempts: maxAttempts}

			dying := newAlertWorker(t, diesBeforeRecording{h.Store}, options)
			if _, err := dying.ProcessOnce(ctx); !errors.Is(err, errWorkerDied) {
				t.Fatalf("the worker dies before recording, got %v", err)
			}
			h.Elapse(t, time.Hour)
			processed, err := newAlertWorker(t, h.Store, options).ProcessOnce(ctx)
			if err != nil {
				t.Fatal(err)
			}
			got := f.delivery(rule.ID)
			mu.Lock()
			defer mu.Unlock()
			if maxAttempts == 2 {
				if processed != 1 || !slices.Equal(received, []string{id, id}) || got.Status != "delivered" || got.Attempts != 2 {
					t.Fatalf("the delivery is sent again under its id and recorded: processed %d, received %v, %+v", processed, received, got)
				}
				return
			}
			if processed != 0 || !slices.Equal(received, []string{id}) || got.Status != "failed" || got.Attempts != 1 || got.LastError != "the outcome of the last attempt was never recorded" {
				t.Fatalf("the delivery fails without another send: processed %d, received %v, %+v", processed, received, got)
			}
		})
	}
}

// errWorkerDied is how diesBeforeRecording ends a send.
var errWorkerDied = errors.New("the worker died")

// diesBeforeRecording is a store a worker dies against after its request
// ended: no outcome is ever recorded.
type diesBeforeRecording struct{ control.Store }

func (diesBeforeRecording) CompleteAlertDelivery(context.Context, string, string, string, string, time.Duration) (control.AlertDelivery, error) {
	return control.AlertDelivery{}, errWorkerDied
}

// alertDeliveryErasedInFlightRecordsNoOutcome checks a delivery that
// maintenance cleanup erases while it is in flight: the send's outcome is
// refused, as for a dispatch taken over, and nothing is left to send again.
func alertDeliveryErasedInFlightRecordsNoOutcome(t *testing.T, h alertHarness) {
	t.Helper()
	store, admin := h.Store, h.Admin
	f := newAlertFixture(t, h)
	rule := f.rule(f.app.ID, "Erased", "true")
	f.fire("high")
	id := f.delivery(rule.ID).ID
	dispatchAs(t, store, "worker-a", time.Minute)
	if _, err := store.MaintenanceCleanup(admin.In(t.Context()), control.MaintenanceCleanupRequest{
		ApplicationID: f.app.ID, Before: time.Now().Add(time.Hour), Confirmation: control.CleanupConfirmation, IncludeAlertDeliveries: true,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CompleteAlertDelivery(t.Context(), "worker-a", id, "delivered", "", 0); !errors.Is(err, control.ErrLeaseLost) {
		t.Fatalf("the erased delivery's outcome is refused, got %v", err)
	}
	h.Elapse(t, time.Hour)
	if dispatched := dispatchAs(t, store, "worker-b", time.Minute); len(dispatched) != 0 {
		t.Fatalf("nothing erased is sent again: %s", brief(dispatched))
	}
}

// alertCancelledDeliveryIsNeverSent runs the delivery worker against a webhook
// that stalls: while it is blocked on the first delivery the rule of the
// second is deleted, so the second, which no dispatch held, is cancelled and
// its target receives nothing. The worker dispatched the first alone, under a
// token of its own and a lease of one request and two margins.
func alertCancelledDeliveryIsNeverSent(t *testing.T, h alertHarness) {
	t.Helper()
	ctx := t.Context()
	f := newAlertFixture(t, h)
	var firstHits, secondHits atomic.Int32
	reached, release := make(chan struct{}), make(chan struct{})
	first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if firstHits.Add(1) == 1 {
			close(reached)
		}
		<-release
	}))
	defer first.Close()
	second := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { secondHits.Add(1) }))
	defer second.Close()
	rules := map[string]control.AlertRule{}
	for name, server := range map[string]*httptest.Server{"first": first, "second": second} {
		rule, err := h.Store.CreateAlertRule(h.Admin.In(ctx), control.AlertRule{
			ApplicationID: f.app.ID, Name: name, Enabled: true, EventType: "attack", Severity: "high", Condition: "hook == " + name, Target: server.URL,
		})
		if err != nil {
			t.Fatal(err)
		}
		rules[name] = rule
	}
	f.fireHook("first", "high")
	f.fireHook("second", "high")
	firstID := f.delivery(rules["first"].ID).ID

	recorder := &dispatchRecorder{Store: h.Store}
	worker := newAlertWorker(t, recorder, alerting.Options{AllowPrivateTargets: true, RequestTimeout: 2 * time.Second})
	type outcome struct {
		processed int
		err       error
	}
	done := make(chan outcome, 1)
	go func() {
		n, err := worker.ProcessOnce(ctx)
		done <- outcome{n, err}
	}()
	select {
	case <-reached:
	case <-time.After(10 * time.Second):
		close(release)
		<-done
		t.Fatal("the worker never reached the first webhook")
	}
	deleted := h.Store.DeleteAlertRule(h.Admin.In(ctx), rules["second"].ID)
	close(release)
	result := <-done
	if deleted != nil {
		t.Fatalf("delete: %v", deleted)
	}
	if result.err != nil || result.processed != 1 {
		t.Fatalf("the worker completes the one delivery it sent: %+v; second target hits %d", result, secondHits.Load())
	}
	if hits := secondHits.Load(); hits != 0 {
		t.Fatalf("a cancelled delivery's target received %d requests", hits)
	}
	if len(recorder.dispatches) != 1 {
		t.Fatalf("the worker dispatched only the first delivery: %+v", recorder.dispatches)
	}
	// A lease runs from the dispatch, after the delivery was created, so one
	// that lasts more than half its length past the creation is live.
	dispatch, delivery := recorder.dispatches[0].dispatch, recorder.dispatches[0].delivery
	if delivery.ID != firstID || dispatch.Lease != 2*time.Second+10*time.Second || delivery.ClaimedBy != dispatch.Token ||
		delivery.LeaseUntil == nil || !delivery.LeaseUntil.After(delivery.CreatedAt.Add(dispatch.Lease/2)) {
		t.Fatalf("the first delivery is dispatched under the worker's token for one request and two margins: %+v %+v", dispatch, delivery)
	}
	if got := f.delivery(rules["first"].ID); got.Status != "delivered" {
		t.Fatalf("the first delivery was sent: %s", brief([]control.AlertDelivery{got}))
	}
	if got := f.deliveries(control.AlertDeliveryQuery{ApplicationID: f.app.ID, Status: "cancelled"}); len(got) != 1 || got[0].AlertRuleName != "second" {
		t.Fatalf("the second delivery is cancelled: %s", brief(got))
	}
}

func newAlertWorker(t *testing.T, store control.Store, opts alerting.Options) *alerting.Worker {
	t.Helper()
	worker, err := alerting.NewWorker(store, nil, opts)
	if err != nil {
		t.Fatal(err)
	}
	return worker
}

// dispatchRecorder is a store that records every dispatch that found a
// delivery: what the worker asked for, and what it got.
type dispatchRecorder struct {
	control.Store
	dispatches []recordedDispatch
}

type recordedDispatch struct {
	dispatch control.AlertDispatch
	delivery control.AlertDelivery
}

func (r *dispatchRecorder) DispatchAlertDelivery(ctx context.Context, dispatch control.AlertDispatch) (control.AlertDelivery, bool, error) {
	delivery, found, err := r.Store.DispatchAlertDelivery(ctx, dispatch)
	if found {
		r.dispatches = append(r.dispatches, recordedDispatch{dispatch, delivery})
	}
	return delivery, found, err
}

// A dispatch checks that a due delivery may still be sent rather than trusting
// that whatever made it unsendable also cancelled it: each case changes the
// database directly, so the refusal cannot depend on the writers that
// normally cancel. The dispatch cancels the delivery instead of sending it. A
// rule whose application is gone is
// TestPostgresDeliveryOfARuleWhoseApplicationWasDeletedIsNotSent.
func TestPostgresDispatchCancelsAnUnsendableDeliveryLeftQueued(t *testing.T) {
	for name, unsendable := range map[string]func(rule control.AlertRule, f postgresAlertFixture) (string, string){
		"the rule's activation ended": func(rule control.AlertRule, _ postgresAlertFixture) (string, string) {
			return `UPDATE alert_rules SET activation = activation + 1 WHERE id = $1`, rule.ID
		},
		"the delivery's application is gone": func(_ control.AlertRule, f postgresAlertFixture) (string, string) {
			return `UPDATE applications SET deleted_at = now() WHERE id = $1`, f.app.ID
		},
	} {
		t.Run(name, func(t *testing.T) {
			store, admin := openScratchStore(t)
			ctx := t.Context()
			f := newPostgresAlertFixture(t, store, admin)
			// A rule of every application, so only the delivery's own
			// application decides the second case.
			rule, err := store.CreateAlertRule(admin.In(ctx), control.AlertRule{Name: "Everywhere", Enabled: true, EventType: "attack", Severity: "high", Target: "https://hooks.example.test/x"})
			if err != nil {
				t.Fatal(err)
			}
			f.ingest()
			statement, id := unsendable(rule, f)
			if _, err := store.db.ExecContext(ctx, statement, id); err != nil {
				t.Fatal(err)
			}
			if dispatched := dispatchAs(t, store, "worker-a", time.Minute); len(dispatched) != 0 {
				t.Fatalf("the delivery must not be dispatched: %s", brief(dispatched))
			}
			if got := queryLines(t, store.db, `SELECT status, claimed_by IS NULL, attempts FROM alert_deliveries WHERE alert_rule_id = $1`, rule.ID); !slices.Equal(got, []string{"cancelled true 0"}) {
				t.Fatalf("the delivery is cancelled, unclaimed and unattempted: %q", got)
			}
		})
	}
}
