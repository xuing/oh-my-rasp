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
// held (inFlightBodyBytes). Tests change it.
var bodyAdmissionWait = 5 * time.Second

const (
	// inFlightBodyBytes bounds the requests with a body the server holds at
	// once: each body counted at its declared length or, chunked, at its
	// operation's whole budget, and each request at requestOverhead more.
	// Holding and parsing a body costs a small multiple of its size (the
	// bytes, the decoder's copy, the parsed values), so peak memory for
	// bodies stays a small multiple of this; the measurements are in the
	// commit that set it. A request that waits bodyAdmissionWait for room,
	// or finds maxBodyWaiters already waiting, is answered 429, as a rate
	// limit would.
	inFlightBodyBytes = 16 << 20
	// requestOverhead is what holding a request costs apart from its body.
	// A request held reading its body measured 24 KiB: 16 KiB of heap (the
	// connection's read and write buffers, the request with its header
	// map, URL, context and deadline timer) and 8.5 KiB of goroutine stack.
	// Parsing its body and the principal it authenticated as add to that,
	// so a request is charged 32 KiB, and a body of two bytes costs what a
	// request costs.
	requestOverhead = 32 << 10
	// maxBodyWaiters bounds the requests waiting for room. A waiter holds
	// its request but no body, so the waiters hold at most what as many
	// requests admitted with empty bodies would.
	maxBodyWaiters = inFlightBodyBytes / requestOverhead
)

// errBodiesBusy is a request that found no room among the bodies the server
// holds (inFlightBodyBytes) within bodyAdmissionWait, or found
// maxBodyWaiters already waiting for it.
var errBodiesBusy = errors.New("the server is holding as many request bodies as it takes")

// bodyAdmission is the room among the requests with a body the server holds
// at once (inFlightBodyBytes), the places of the requests waiting for it
// (maxBodyWaiters), and what /metrics reports of both.
type bodyAdmission struct {
	room    *semaphore.Weighted
	waiters chan struct{}

	held, heldBytes, waiting           atomic.Int64
	heldMax, heldBytesMax, waitingMax  atomic.Int64
	admitted, refusedFull, refusedWait atomic.Int64
}

func newBodyAdmission() *bodyAdmission {
	return &bodyAdmission{room: semaphore.NewWeighted(inFlightBodyBytes), waiters: make(chan struct{}, maxBodyWaiters)}
}

// holdBody serves r holding room among the requests with a body the server
// holds (inFlightBodyBytes) for r's body and request: its declared length
// or, chunked, its operation's whole budget, and requestOverhead. The room
// is given back when serve returns, or panics. Only a body declared JSON
// and within its budget waits for room, as one of at most maxBodyWaiters,
// for at most bodyAdmissionWait.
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
	weight := budget.bytes
	if r.ContentLength >= 0 {
		weight = r.ContentLength
	}
	weight += requestOverhead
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
	gauge("ohmyrasp_request_bodies_room_bytes", "Room for the requests with a body the API holds at once, in bytes", inFlightBodyBytes)
	gauge("ohmyrasp_request_bodies_held", "Requests with a body the API holds", a.held.Load())
	gauge("ohmyrasp_request_bodies_held_bytes", "Room the requests held take: each body's declared length, or its operation's whole budget when chunked, and a fixed charge a request", a.heldBytes.Load())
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
