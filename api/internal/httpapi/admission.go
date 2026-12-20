package httpapi

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/ohmyrasp/control-plane/internal/plan"
	"golang.org/x/sync/semaphore"
)

// bodyAdmissionWait is how long a request waits for room among the bodies
// held (bodyRoom). Tests change it.
var bodyAdmissionWait = 5 * time.Second

const (
	// bodyRoom bounds the memory reading request bodies, and holding what
	// was read of them while they are served, may take at once. Each
	// request with a body is charged, when it is admitted and before its
	// body is read, the most reading it can cost: plan.Body.Cost, computed
	// from the contract and its declared length. What a handler then does
	// with the value, and the request's connection, are not charged here.
	// A request that waits bodyAdmissionWait for room, or finds
	// maxBodyWaiters already waiting, is answered 429, as a rate limit
	// would.
	bodyRoom = 128 << 20
	// maxBodyWaiters bounds the requests waiting for room. A waiter holds
	// its request and connection, with no body read, but no room.
	maxBodyWaiters = 512
)

// errBodiesBusy is a request that found no room among the bodies the server
// holds (bodyRoom) within bodyAdmissionWait, or found maxBodyWaiters already
// waiting for it.
var errBodiesBusy = errors.New("the server is holding as many request bodies as it takes")

// bodyAdmission is the room among the requests with a body the server holds
// at once (bodyRoom), the places of the requests waiting for it
// (maxBodyWaiters), and what /metrics reports of both.
type bodyAdmission struct {
	room    *semaphore.Weighted
	waiters chan struct{}

	held, heldBytes, waiting           atomic.Int64
	heldMax, heldBytesMax, waitingMax  atomic.Int64
	admitted, refusedFull, refusedWait atomic.Int64
}

func newBodyAdmission() *bodyAdmission {
	return &bodyAdmission{room: semaphore.NewWeighted(bodyRoom), waiters: make(chan struct{}, maxBodyWaiters)}
}

// holdBody runs serve, which reads the body of r, of length bytes (-1
// when r does not say), holding room for the most that can cost
// (bodyRoom). The room is given back when serve returns, or panics. Only a
// body declared JSON and within its limit of bytes waits for room, as one
// of at most maxBodyWaiters, for at most bodyAdmissionWait.
func (s *Server) holdBody(r *http.Request, length int64, body *plan.Body, serve func()) error {
	// A body is read only as the JSON it is declared to be, declared once;
	// a request without one (no length declared, or none) needs no
	// declaration.
	if declared := r.Header.Values("Content-Type"); length != 0 && (len(declared) != 1 || !declaresJSON(declared[0])) {
		return errNotJSONMediaType
	}
	if length > body.Limits.Bytes {
		return plan.ErrTooManyBytes
	}
	weight := body.Cost(length)
	if err := s.bodies.admit(r.Context(), weight); err != nil {
		return err
	}
	defer s.bodies.release(weight)
	serve()
	return nil
}

// admit takes weight of the room, waiting for it when it is not free.
func (a *bodyAdmission) admit(ctx context.Context, weight int64) error {
	if !a.room.TryAcquire(weight) {
		if err := a.wait(ctx, weight); err != nil {
			return err
		}
	}
	a.admitted.Add(1)
	raise(&a.heldMax, a.held.Add(1))
	raise(&a.heldBytesMax, a.heldBytes.Add(weight))
	return nil
}

func (a *bodyAdmission) release(weight int64) {
	a.held.Add(-1)
	a.heldBytes.Add(-weight)
	a.room.Release(weight)
}

// wait takes weight of the room once it is free, unless maxBodyWaiters are
// waiting already or it is not free within bodyAdmissionWait.
func (a *bodyAdmission) wait(ctx context.Context, weight int64) error {
	select {
	case a.waiters <- struct{}{}:
		defer func() { <-a.waiters }()
	default:
		a.refusedFull.Add(1)
		return errBodiesBusy
	}
	raise(&a.waitingMax, a.waiting.Add(1))
	defer a.waiting.Add(-1)
	ctx, cancel := context.WithTimeout(ctx, bodyAdmissionWait)
	defer cancel()
	if err := a.room.Acquire(ctx, weight); err != nil {
		a.refusedWait.Add(1)
		return errBodiesBusy
	}
	return nil
}

// raise makes peak at least value.
func raise(peak *atomic.Int64, value int64) {
	for current := peak.Load(); value > current && !peak.CompareAndSwap(current, value); current = peak.Load() {
	}
}

// writeMetrics writes the admission as /metrics reports it: the requests and
// room held and the requests waiting now, the most of each since the process
// started, which a scrape between two bursts would miss, and the requests
// admitted and refused.
func (a *bodyAdmission) writeMetrics(b *strings.Builder) {
	gauge := func(name string, help string, value int64) {
		writeMetricHeader(b, name, help, "gauge")
		writeMetric(b, name, nil, float64(value))
	}
	gauge("ohmyrasp_request_bodies_room_bytes", "Memory reading request bodies, and holding what was read while they are served, may take at once, in bytes", bodyRoom)
	gauge("ohmyrasp_request_bodies_held", "Requests with a body the API holds", a.held.Load())
	gauge("ohmyrasp_request_bodies_held_bytes", "Room held by the requests with a body the API holds, each charged the most reading a body of its declared length can cost, in bytes", a.heldBytes.Load())
	gauge("ohmyrasp_request_bodies_waiting", "Requests with a body waiting for room", a.waiting.Load())
	gauge("ohmyrasp_request_bodies_held_max", "Most requests with a body held at once since the API started", a.heldMax.Load())
	gauge("ohmyrasp_request_bodies_held_bytes_max", "Most room held at once since the API started, in bytes", a.heldBytesMax.Load())
	gauge("ohmyrasp_request_bodies_waiting_max", "Most requests with a body waiting for room at once since the API started", a.waitingMax.Load())
	writeMetricHeader(b, "ohmyrasp_request_bodies_admitted_total", "Requests with a body admitted to be read", "counter")
	writeMetric(b, "ohmyrasp_request_bodies_admitted_total", nil, float64(a.admitted.Load()))
	writeMetricHeader(b, "ohmyrasp_request_bodies_refused_total", "Requests with a body answered 429 for want of room: full when every place to wait was taken, waited when no room came within the wait or the client left", "counter")
	writeMetric(b, "ohmyrasp_request_bodies_refused_total", labels{"reason": "full"}, float64(a.refusedFull.Load()))
	writeMetric(b, "ohmyrasp_request_bodies_refused_total", labels{"reason": "waited"}, float64(a.refusedWait.Load()))
}
