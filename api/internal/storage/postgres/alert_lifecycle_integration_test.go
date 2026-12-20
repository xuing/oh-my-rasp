package postgres

import (
	"context"
	"errors"
	"fmt"
	"maps"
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

// alertDispatchRefusesWhatCancellationTook checks that a worker which claimed
// several deliveries may send one only while it is still queued: a delivery
// cancelled after the claim refuses the send and every completion, a delivery
// being sent is left to finish, and a send cannot begin twice.
func alertDispatchRefusesWhatCancellationTook(t *testing.T, h alertHarness) {
	t.Helper()
	ctx := t.Context()
	store := h.Store
	f := newAlertFixture(t, h)
	first := f.rule(f.app.ID, "First", "hook == first")
	second := f.rule(f.app.ID, "Second", "hook == second")
	f.fireHook("first", "high")
	f.fireHook("second", "high")
	claimed := claimAs(t, store, "worker-a", 30*time.Second)
	firstID, secondID := f.delivery(first.ID).ID, f.delivery(second.ID).ID
	if len(claimed) != 2 {
		t.Fatalf("the worker claims both deliveries, got %d", len(claimed))
	}

	begin(t, store, "worker-a", firstID)
	if err := store.BeginAlertDispatch(ctx, "worker-a", firstID, time.Minute); !errors.Is(err, control.ErrLeaseLost) {
		t.Fatalf("a send cannot begin twice, got %v", err)
	}
	if err := store.DeleteAlertRule(h.Admin.In(ctx), second.ID); err != nil {
		t.Fatalf("delete the second rule while the first is being sent: %v", err)
	}
	if err := store.BeginAlertDispatch(ctx, "worker-a", secondID, time.Minute); !errors.Is(err, control.ErrLeaseLost) {
		t.Fatalf("a cancelled delivery must not be sent, got %v", err)
	}
	for _, status := range []string{"delivered", "queued"} {
		if _, err := store.CompleteAlertDelivery(ctx, "worker-a", secondID, status, "", 0); !errors.Is(err, control.ErrLeaseLost) {
			t.Fatalf("completing a cancelled delivery as %s must lose the lease, got %v", status, err)
		}
	}
	if err := store.BeginAlertDispatch(ctx, "worker-b", firstID, time.Minute); !errors.Is(err, control.ErrLeaseLost) {
		t.Fatalf("another worker cannot begin a send it did not claim, got %v", err)
	}
	if err := store.BeginAlertDispatch(ctx, "worker-a", "adl_missing", time.Minute); !errors.Is(err, control.ErrLeaseLost) {
		t.Fatalf("a missing delivery must not be sent, got %v", err)
	}

	f.disable(first.ID)
	if got := f.delivery(first.ID); got.Status != "queued" {
		t.Fatalf("a delivery being sent must survive the cancellation, got %s", got.Status)
	}
	if _, err := store.CompleteAlertDelivery(ctx, "worker-a", firstID, "delivered", "", 0); err != nil {
		t.Fatalf("the send completes and records its outcome: %v", err)
	}
	if got, cancelled := f.delivery(first.ID), f.delivery(second.ID); got.Status != "delivered" || cancelled.Status != "cancelled" {
		t.Fatalf("expected delivered and cancelled, got %s", brief([]control.AlertDelivery{got, cancelled}))
	}
}

// alertClaimHoldsUntilItsLeaseRunsOut checks that a claim belongs to its
// worker until the lease runs out on the store's clock, and then to the
// worker that claims it next: the first worker can no longer send, and a
// send that outlives its own lease cannot record an outcome.
func alertClaimHoldsUntilItsLeaseRunsOut(t *testing.T, h alertHarness) {
	t.Helper()
	ctx := t.Context()
	store := h.Store
	f := newAlertFixture(t, h)
	rule := f.rule(f.app.ID, "Reclaimed", "true")
	f.fire("high")
	id := f.delivery(rule.ID).ID
	first := claimAs(t, store, "worker-a", time.Minute)
	if got, ok := first[id]; !ok || got.ClaimedBy != "worker-a" || got.LeaseUntil == nil {
		t.Fatalf("worker-a holds the claim: %#v", first)
	}
	h.Elapse(t, 50*time.Second)
	if got := claimAs(t, store, "worker-b", time.Minute); len(got) != 0 {
		t.Fatalf("a live claim is not taken over: %#v", got)
	}
	h.Elapse(t, 20*time.Second)
	if err := store.BeginAlertDispatch(ctx, "worker-a", id, time.Minute); !errors.Is(err, control.ErrLeaseLost) {
		t.Fatalf("an expired lease must not begin a send, got %v", err)
	}
	if got := claimAs(t, store, "worker-b", time.Minute); got[id].ClaimedBy != "worker-b" {
		t.Fatalf("the delivery is reclaimed by worker-b: %#v", got)
	}
	if err := store.BeginAlertDispatch(ctx, "worker-a", id, time.Minute); !errors.Is(err, control.ErrLeaseLost) {
		t.Fatalf("the first worker's claim is gone, got %v", err)
	}
	begin(t, store, "worker-b", id)
	h.Elapse(t, 2*time.Minute)
	if _, err := store.CompleteAlertDelivery(ctx, "worker-b", id, "delivered", "", 0); !errors.Is(err, control.ErrLeaseLost) {
		t.Fatalf("a send that outlived its lease cannot complete, even before anyone reclaimed it, got %v", err)
	}
}

// alertDispatchExtendsTheLeaseOverTheSend checks that a send's lease lasts
// exactly as long as the worker asked for when the send began, however little
// of the claim was left: a second before that it still holds, and a second
// after it the send's outcome is refused and the delivery is claimed again.
// Asking for less than the claim has left never shortens the claim.
func alertDispatchExtendsTheLeaseOverTheSend(t *testing.T, h alertHarness) {
	t.Helper()
	ctx := t.Context()
	store := h.Store
	f := newAlertFixture(t, h)
	const sendWithin = 2 * time.Minute
	begun := func(hook string) string {
		t.Helper()
		rule := f.rule(f.app.ID, hook, "hook == "+hook)
		f.fireHook(hook, "high")
		id := f.delivery(rule.ID).ID
		claimAs(t, store, "worker-a", 10*time.Second)
		h.Elapse(t, 5*time.Second)
		if err := store.BeginAlertDispatch(ctx, "worker-a", id, sendWithin); err != nil {
			t.Fatalf("begin: %v", err)
		}
		return id
	}

	before := begun("before")
	h.Elapse(t, sendWithin-time.Second)
	if got := claimAs(t, store, "worker-b", time.Minute); len(got) != 0 {
		t.Fatalf("a second before the extended lease runs out, the send is not reclaimed: %s", brief(slices.Collect(maps.Values(got))))
	}
	if got, err := store.CompleteAlertDelivery(ctx, "worker-a", before, "delivered", "", 0); err != nil || got.Status != "delivered" {
		t.Fatalf("a second before the extended lease runs out, the send records its outcome: %#v %v", got, err)
	}

	after := begun("after")
	h.Elapse(t, sendWithin+time.Second)
	if _, err := store.CompleteAlertDelivery(ctx, "worker-a", after, "delivered", "", 0); !errors.Is(err, control.ErrLeaseLost) {
		t.Fatalf("a second after the extended lease ran out, the send's outcome is refused: %v", err)
	}
	if got := claimAs(t, store, "worker-b", time.Minute); len(got) != 1 || got[after].ID != after {
		t.Fatalf("a second after the extended lease ran out, the delivery is claimed again: %s", brief(slices.Collect(maps.Values(got))))
	}

	rule := f.rule(f.app.ID, "Long claim", "hook == long")
	f.fireHook("long", "high")
	long := f.delivery(rule.ID).ID
	claimAs(t, store, "worker-a", 2*time.Minute)
	if err := store.BeginAlertDispatch(ctx, "worker-a", long, time.Second); err != nil {
		t.Fatalf("begin: %v", err)
	}
	h.Elapse(t, 2*time.Minute-time.Second)
	if _, err := store.CompleteAlertDelivery(ctx, "worker-a", long, "delivered", "", 0); err != nil {
		t.Fatalf("a short send window leaves the longer claim in place to its end: %v", err)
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
	claimAs(t, store, "worker-a", time.Minute)
	begin(t, store, "worker-a", id)
	got, err := store.CompleteAlertDelivery(t.Context(), "worker-a", id, "queued", "the target answered HTTP 503", 5*time.Minute)
	if err != nil || got.Status != "queued" || got.Attempts != 1 || got.NextAttemptAt == nil {
		t.Fatalf("the failure queues a retry: %#v %v", got, err)
	}
	h.Elapse(t, 4*time.Minute)
	if claimed := claimAs(t, store, "worker-b", time.Minute); len(claimed) != 0 {
		t.Fatalf("a retry is not due before its delay: %#v", claimed)
	}
	h.Elapse(t, 2*time.Minute)
	if claimed := claimAs(t, store, "worker-b", time.Minute); claimed[id].Attempts != 1 {
		t.Fatalf("the retry is due once its delay passed: %#v", claimed)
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
				claimAs(t, store, "worker-a", time.Minute)
				begin(t, store, "worker-a", id)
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
				if claimed := claimAs(t, store, "worker-b", time.Minute); len(claimed) != 0 {
					t.Fatalf("nothing queued before the disable is sent after enabling: %s", brief(slices.Collect(maps.Values(claimed))))
				}
				if got := f.delivery(rule.ID); got.Status != "cancelled" || got.Attempts != 1 || got.LastError != reason {
					t.Fatalf("the delivery stays cancelled with its attempt and error: %#v", got)
				}
			})
		}
	}
}

// alertClaimHandsOutTheOldestFirst checks that a claim returns its deliveries
// in the order they were created, which the worker sends them in. Eight
// deliveries with random IDs leave one chance in 40320 that another order
// passes.
func alertClaimHandsOutTheOldestFirst(t *testing.T, h alertHarness) {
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
	claimed, err := h.Store.ClaimAlertDeliveries(t.Context(), "worker-a", deliveries, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, delivery := range claimed {
		got = append(got, delivery.ID)
	}
	if len(want) != deliveries || !slices.Equal(got, want) {
		t.Fatalf("the claim hands out the oldest first:\n got %v\nwant %v", got, want)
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
		claimAs(t, store, "worker-a", time.Minute)
		begin(t, store, "worker-a", id)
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
func alertSendLostDuringADisableIsNotRepeatedAfterReenabling(t *testing.T, h alertHarness) {
	t.Helper()
	store := h.Store
	f := newAlertFixture(t, h)
	rule := f.rule(f.app.ID, "Interrupted", "true")
	f.fire("high")
	id := f.delivery(rule.ID).ID
	claimAs(t, store, "worker-a", time.Minute)
	begin(t, store, "worker-a", id)
	f.disable(rule.ID)
	h.Elapse(t, time.Hour)
	f.enable(rule.ID)
	if claimed := claimAs(t, store, "worker-b", time.Minute); len(claimed) != 0 {
		t.Fatalf("a delivery queued before the disable is not sent again: %s", brief(slices.Collect(maps.Values(claimed))))
	}
	if got := f.delivery(rule.ID); got.Status != "cancelled" || got.Attempts != 0 {
		t.Fatalf("the claim cancels it instead: %#v", got)
	}
	if _, err := store.CompleteAlertDelivery(t.Context(), "worker-a", id, "delivered", "", 0); !errors.Is(err, control.ErrLeaseLost) {
		t.Fatalf("the dead worker's late completion loses its lease, got %v", err)
	}
}

// alertDeliveriesAreCopiedOutOfTheStore checks that a caller changing the
// times of a delivery the store returned changes nothing the store holds: a
// claim's lease and a retry's delay stand whatever the caller does to its copy.
func alertDeliveriesAreCopiedOutOfTheStore(t *testing.T, h alertHarness) {
	t.Helper()
	store := h.Store
	f := newAlertFixture(t, h)
	rule := f.rule(f.app.ID, "Copied", "true")
	f.fire("high")
	id := f.delivery(rule.ID).ID
	backdate := func(deliveries ...control.AlertDelivery) {
		past := time.Now().Add(-24 * time.Hour)
		for _, delivery := range deliveries {
			for _, at := range []*time.Time{delivery.LeaseUntil, delivery.NextAttemptAt, delivery.DispatchingAt, delivery.DeliveredAt} {
				if at != nil {
					*at = past
				}
			}
		}
	}

	backdate(slices.Collect(maps.Values(claimAs(t, store, "worker-a", time.Hour)))...)
	backdate(f.deliveries(control.AlertDeliveryQuery{RuleID: rule.ID})...)
	if got := claimAs(t, store, "worker-b", time.Hour); len(got) != 0 {
		t.Fatalf("a claim's lease stands whatever its caller does to the copy it got: %s", brief(slices.Collect(maps.Values(got))))
	}
	begin(t, store, "worker-a", id)
	retried, err := store.CompleteAlertDelivery(t.Context(), "worker-a", id, "queued", "the https target hooks.example.test answered HTTP 503", time.Hour)
	if err != nil || retried.NextAttemptAt == nil {
		t.Fatalf("the failure queues a retry: %#v %v", retried, err)
	}
	backdate(retried)
	backdate(f.deliveries(control.AlertDeliveryQuery{RuleID: rule.ID})...)
	if got := claimAs(t, store, "worker-b", time.Hour); len(got) != 0 {
		t.Fatalf("a retry's delay stands whatever its caller does to the copy it got: %s", brief(slices.Collect(maps.Values(got))))
	}
}

// alertCancelledDeliveryIsNeverSent runs the delivery worker against a webhook
// that stalls: it claims both deliveries in one claim, oldest first, and while
// it is blocked on the first target the rule of the second is deleted, so the
// second target receives nothing.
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
	want := []string{f.delivery(rules["first"].ID).ID, f.delivery(rules["second"].ID).ID}

	recorder := &claimRecorder{Store: h.Store}
	worker := newAlertWorker(t, recorder, alerting.Options{AllowPrivateTargets: true})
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
		t.Fatalf("the worker completes the one delivery it sent: %+v; claims %v, want [%v]; second target hits %d", result, recorder.claims, want, secondHits.Load())
	}
	if len(recorder.claims) != 1 || !slices.Equal(recorder.claims[0].ids(), want) {
		t.Fatalf("one claim holds both deliveries, oldest first: got %v, want [%v]", recorder.claims, want)
	}
	// A lease runs from the claim, after the delivery was created, so one
	// that lasts more than half its length past the creation is live.
	claim := recorder.claims[0]
	for _, delivery := range claim.claimed {
		if delivery.ClaimedBy != claim.token || delivery.LeaseUntil == nil || !delivery.LeaseUntil.After(delivery.CreatedAt.Add(claim.leaseTTL/2)) {
			t.Fatalf("each delivery is claimed under the worker's token %q, leased for %s: %s claimed by %q until %v, created %v",
				claim.token, claim.leaseTTL, delivery.ID, delivery.ClaimedBy, delivery.LeaseUntil, delivery.CreatedAt)
		}
	}
	if hits := secondHits.Load(); hits != 0 {
		t.Fatalf("a cancelled delivery's target received %d requests", hits)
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

// claimRecorder is a store that records the deliveries of every claim, in
// the order the claim returned them.
type claimRecorder struct {
	control.Store
	claims []recordedClaim
}

// recordedClaim is one claim: the token and lease the worker asked for, and
// what it got.
type recordedClaim struct {
	token    string
	leaseTTL time.Duration
	claimed  []control.AlertDelivery
}

func (c recordedClaim) ids() []string {
	ids := make([]string, len(c.claimed))
	for i, delivery := range c.claimed {
		ids[i] = delivery.ID
	}
	return ids
}

func (r *claimRecorder) ClaimAlertDeliveries(ctx context.Context, workerID string, limit int, leaseTTL time.Duration) ([]control.AlertDelivery, error) {
	claimed, err := r.Store.ClaimAlertDeliveries(ctx, workerID, limit, leaseTTL)
	r.claims = append(r.claims, recordedClaim{token: workerID, leaseTTL: leaseTTL, claimed: claimed})
	return claimed, err
}

// Beginning a send checks that the delivery may still be sent rather than
// trusting that whatever made it unsendable also cancelled it: each case
// changes the database directly, so the refusal cannot depend on the writers
// that normally cancel. A rule whose application is gone is
// TestPostgresDeliveryOfARuleWhoseApplicationWasDeletedIsNotSent.
func TestPostgresDispatchRefusesAnUnsendableClaimLeftQueued(t *testing.T) {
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
			claimed := claimOne(t, store, "worker-a")
			statement, id := unsendable(rule, f)
			if _, err := store.db.ExecContext(ctx, statement, id); err != nil {
				t.Fatal(err)
			}
			if err := store.BeginAlertDispatch(ctx, "worker-a", claimed, time.Minute); !errors.Is(err, control.ErrLeaseLost) {
				t.Fatalf("the send must be refused, got %v", err)
			}
			if got := queryLines(t, store.db, `SELECT status, claimed_by IS NULL FROM alert_deliveries WHERE id = $1`, claimed); !slices.Equal(got, []string{"cancelled true"}) {
				t.Fatalf("the refused delivery is cancelled and unclaimed: %q", got)
			}
		})
	}
}
