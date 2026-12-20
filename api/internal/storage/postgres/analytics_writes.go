package postgres

import (
	"errors"
	"slices"
	"time"
)

// Analytics refuses an insert that spans more partitions than
// max_partitions_per_insert_block (100 by default), and its event tables are
// partitioned by month, so every write the store sends covers one month.
// Deliveries and retractions write the same way (writeInParts):
//
//   - Rows that never failed go in one write per month.
//   - A row in a write of several that failed is written again alone, as is a
//     row that failed alone before or is its month's only row, so a row
//     analytics keeps refusing fails no write but its own.
//   - A row that fails alone counts an attempt and waits analyticsRetryDelay
//     of it before its next one. The first such failure ends the run's single writes:
//     when analytics is down they would all fail, and the rows left untried are
//     tried again once their claim's lease runs out.
//   - A row that has failed alone analyticsQuarantineAttempts times is
//     quarantined: it is still retried, alone, every analyticsMaxRetryDelay,
//     and the backlog metric counts it so an operator sees it.
const (
	analyticsRetryStep          = 30 * time.Second
	analyticsMaxRetryDelay      = 10 * time.Minute
	analyticsQuarantineAttempts = 5
)

// analyticsRetryDelay is how long a row waits after its attempts-th failure
// alone: a step more each time, and the longest delay once it is quarantined.
func analyticsRetryDelay(attempts int) time.Duration {
	if attempts >= analyticsQuarantineAttempts {
		return analyticsMaxRetryDelay
	}
	return analyticsRetryStep * time.Duration(attempts)
}

// analyticsWrite is one kind of row the store writes to analytics.
type analyticsWrite[T any] struct {
	occurredAt   func(T) time.Time
	failedBefore func(T) bool
	// write sends rows of one month to analytics.
	write func([]T) error
	// settle records rows analytics acknowledged.
	settle func([]T) error
	// fail records a row whose write failed alone: an attempt and a delay.
	fail func(T) error
}

// writeInParts writes items as the comment above analyticsRetryStep describes
// and returns how many it settled, with the errors it met.
func writeInParts[T any](items []T, w analyticsWrite[T]) (int, error) {
	settled := 0
	var errs []error
	send := func(part []T) bool {
		if err := w.write(part); err != nil {
			errs = append(errs, err)
			return false
		}
		if err := w.settle(part); err != nil {
			errs = append(errs, err)
			return true
		}
		settled += len(part)
		return true
	}
	// Rows written one at a time go from the least to the most likely to fail,
	// since the first failure ends the run: a month's only row, then the rows of
	// a write that failed, then rows that failed alone before.
	var lone, retried, suspects []T
	months := map[int]int{}
	var groups [][]T
	for _, item := range items {
		if w.failedBefore(item) {
			suspects = append(suspects, item)
			continue
		}
		at := w.occurredAt(item).UTC()
		month := at.Year()*100 + int(at.Month())
		i, ok := months[month]
		if !ok {
			i, months[month] = len(groups), len(groups)
			groups = append(groups, nil)
		}
		groups[i] = append(groups[i], item)
	}
	for _, group := range groups {
		// A group of one is a single write already: sending it twice would only
		// repeat the failure.
		if len(group) == 1 {
			lone = append(lone, group...)
		} else if !send(group) {
			retried = append(retried, group...)
		}
	}
	for _, item := range slices.Concat(lone, retried, suspects) {
		if !send([]T{item}) {
			errs = append(errs, w.fail(item))
			break
		}
	}
	return settled, errors.Join(errs...)
}
