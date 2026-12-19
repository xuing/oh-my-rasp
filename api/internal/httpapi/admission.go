package httpapi

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/sync/semaphore"
)

// bodyAdmissionWait is how long a request waits for room among the bodies
// held (bodyRoom). Tests change it.
var bodyAdmissionWait = 5 * time.Second

const (
	// bodyRoom bounds the memory the requests with a body the server holds
	// at once may take, each charged when it is admitted, before its body is
	// read, the most it can cost (bodyCharge). A request that waits
	// bodyAdmissionWait for room, or finds maxBodyWaiters already waiting,
	// is answered 429, as a rate limit would.
	bodyRoom = 128 << 20
	// byteCharge, valueCharge and requestCharge are what a request costs in
	// resident memory under the Go runtime's default collector, which lets
	// garbage reach the live heap's size before it collects: each byte of
	// its body byteCharge times (the bytes read, the strings decoded from
	// them, the values bound and the copies stored, each with its garbage),
	// each JSON value of it valueCharge bytes, and the request requestCharge
	// (its connection's buffers, the request and its goroutine's stack).
	// Measured with the most of each held at once, an event batch of 2 MiB
	// and 65,536 values cost 25 MiB, one of 131 KB and 65,536 values 8.1
	// MiB, a policy of 363 KB and 46,502 values 10.2 MiB, and a sign-in of
	// 51 bytes 26 KiB: at most 9.2 bytes a byte, 151 a value and 26 KiB a
	// request.
	byteCharge    = 12
	valueCharge   = 192
	requestCharge = 32 << 10
	// maxBodyWaiters bounds the requests waiting for room. A waiter holds
	// its request, about requestCharge, but no room: 16 MiB at most.
	maxBodyWaiters = 512
)

// bodyCharge is the most a request whose body declares length bytes can
// cost (byteCharge, valueCharge, requestCharge): a chunked body (length -1)
// can take its operation's whole budget of bytes, and a body holds at most
// one JSON value in each two bytes, a value and the separator after it,
// and at most its budget's values.
func bodyCharge(length int64, budget bodyBudget) int64 {
	if length < 0 {
		length = budget.bytes
	}
	return byteCharge*length + valueCharge*min(int64(budget.values), (length+1)/2) + requestCharge
}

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

// holdBody serves r holding room among the requests with a body the server
// holds (bodyRoom), the most r can cost (bodyCharge). The room is given
// back when serve returns, or panics. Only a body declared JSON and within
// its budget waits for room, as one of at most maxBodyWaiters, for at most
// bodyAdmissionWait.
func (s *Server) holdBody(r *http.Request, budget bodyBudget, serve func()) error {
	// A body is read only as the JSON it is declared to be, declared once;
	// a request without one (no length declared, or none) needs no
	// declaration.
	if declared := r.Header.Values("Content-Type"); r.ContentLength != 0 && (len(declared) != 1 || !declaresJSON(declared[0])) {
		return errNotJSONMediaType
	}
	if r.ContentLength > budget.bytes {
		return errTooManyBytes
	}
	weight := bodyCharge(r.ContentLength, budget)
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
	gauge("ohmyrasp_request_bodies_room_bytes", "Memory the requests with a body the API holds at once may take, in bytes", bodyRoom)
	gauge("ohmyrasp_request_bodies_held", "Requests with a body the API holds", a.held.Load())
	gauge("ohmyrasp_request_bodies_held_bytes", "Memory the requests held may take, each charged the most its declared length can cost, in bytes", a.heldBytes.Load())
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
