package postgres

import (
	"errors"
	"slices"
	"testing"
	"time"
)

type testRow struct {
	name     string
	at       time.Time
	attempts int
}

// rowWrites records what writeInParts sends. A part is refused when it holds
// a poisoned row, when analytics is down, or when it spans months, as
// ClickHouse refuses an insert over too many partitions.
type rowWrites struct {
	t        *testing.T
	poisoned map[string]bool
	down     bool
	parts    [][]string
	settled  []string
	failed   []string
}

func (w *rowWrites) write() analyticsWrite[testRow] {
	return analyticsWrite[testRow]{
		occurredAt:   func(r testRow) time.Time { return r.at },
		failedBefore: func(r testRow) bool { return r.attempts > 0 },
		write: func(part []testRow) error {
			var names []string
			for _, r := range part {
				names = append(names, r.name)
			}
			w.parts = append(w.parts, names)
			for _, r := range part {
				if r.at.Month() != part[0].at.Month() || r.at.Year() != part[0].at.Year() {
					w.t.Errorf("a write spans months: %v", names)
					return errors.New("too many partitions")
				}
				if w.down || w.poisoned[r.name] {
					return errors.New("refused")
				}
			}
			return nil
		},
		settle: func(part []testRow) error {
			for _, r := range part {
				w.settled = append(w.settled, r.name)
			}
			return nil
		},
		fail: func(r testRow) error {
			w.failed = append(w.failed, r.name)
			return nil
		},
	}
}

func month(m int) time.Time { return time.Date(2026, time.Month(m), 10, 0, 0, 0, 0, time.UTC) }

func TestAnalyticsWritesGoAMonthAtATimeAndIsolateWhatFails(t *testing.T) {
	rows := []testRow{
		{name: "jan-a", at: month(1)}, {name: "mar-a", at: month(3)}, {name: "jan-poison", at: month(1)},
		{name: "feb-a", at: month(2)}, {name: "jan-b", at: month(1)}, {name: "mar-b", at: month(3)},
	}
	w := &rowWrites{t: t, poisoned: map[string]bool{"jan-poison": true}}
	settled, err := writeInParts(rows, w.write())
	want := [][]string{
		{"jan-a", "jan-poison", "jan-b"}, {"mar-a", "mar-b"}, // a write per month, in the order months first appear
		{"feb-a"}, {"jan-a"}, {"jan-poison"}, // then alone: a month's only row, then the failed write's rows until one fails
	}
	if !slices.EqualFunc(w.parts, want, slices.Equal) {
		t.Fatalf("expected writes %v, got %v", want, w.parts)
	}
	if err == nil || settled != 4 || !slices.Equal(w.settled, []string{"mar-a", "mar-b", "feb-a", "jan-a"}) || !slices.Equal(w.failed, []string{"jan-poison"}) {
		t.Fatalf("expected four settled and the poisoned row failed alone, got %d %v failed %v (%v)", settled, w.settled, w.failed, err)
	}

	// The poisoned row failed alone before: it is written alone and last, and
	// its month-mates go together.
	rows = []testRow{{name: "jan-poison", at: month(1), attempts: 1}, {name: "jan-b", at: month(1)}, {name: "jan-c", at: month(1)}, {name: "feb-a", at: month(2)}}
	w = &rowWrites{t: t, poisoned: map[string]bool{"jan-poison": true}}
	if settled, _ := writeInParts(rows, w.write()); settled != 3 || !slices.EqualFunc(w.parts, [][]string{{"jan-b", "jan-c"}, {"feb-a"}, {"jan-poison"}}, slices.Equal) {
		t.Fatalf("expected the suspect written alone and last, got writes %v (%d settled)", w.parts, settled)
	}

	// Analytics is down: the write of January's two rows fails, then February's
	// only row, alone, which ends the run and is the only attempt counted.
	w = &rowWrites{t: t, down: true}
	if settled, err := writeInParts(rows, w.write()); settled != 0 || err == nil || !slices.EqualFunc(w.parts, [][]string{{"jan-b", "jan-c"}, {"feb-a"}}, slices.Equal) || !slices.Equal(w.failed, []string{"feb-a"}) {
		t.Fatalf("expected one write of January and February's row alone, one attempt counted, got writes %v failed %v", w.parts, w.failed)
	}
}

func TestAnalyticsRetryDelayGrowsThenHoldsOnceQuarantined(t *testing.T) {
	var got []time.Duration
	for attempts := 1; attempts <= analyticsQuarantineAttempts+1; attempts++ {
		got = append(got, analyticsRetryDelay(attempts))
	}
	want := []time.Duration{30 * time.Second, time.Minute, 90 * time.Second, 2 * time.Minute, 10 * time.Minute, 10 * time.Minute}
	if !slices.Equal(got, want) {
		t.Fatalf("expected delays %v, got %v", want, got)
	}
}
