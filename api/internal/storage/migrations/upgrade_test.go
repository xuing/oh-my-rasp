package migrations

import (
	"strings"
	"testing"
)

// recorded is the record a store holds after the first n migrations, with
// checksums or, as releases up to v0.4.0 left it, without.
func recorded(all []Migration, n int, checksums bool) []applied {
	var history []applied
	for _, migration := range all[:n] {
		row := applied{version: migration.Version, name: migration.Name}
		if checksums {
			row.checksum = migration.Checksum
		}
		history = append(history, row)
	}
	return history
}

func TestAStoreIsUpgradedOnlyFromARecordThisBuildCanStandOn(t *testing.T) {
	all, err := List(Postgres)
	if err != nil {
		t.Fatal(err)
	}
	last := released[Postgres]
	if len(all) < last+3 {
		t.Fatalf("the cases need three migrations after release %s", lastRelease)
	}
	edit := func(history []applied, at int, change func(*applied)) []applied {
		change(&history[at])
		return history
	}
	for _, tc := range []struct {
		name    string
		history []applied
		// pending and unrecorded are what an accepted record leaves to do;
		// refused is what a refusal must name.
		pending, unrecorded int
		refused             string
	}{
		{name: "an empty store", pending: len(all)},
		{name: "the last release, which recorded no checksums", history: recorded(all, last, false), pending: len(all) - last, unrecorded: last},
		{name: "the last release after its checksums were recorded", history: recorded(all, last, true), pending: len(all) - last},
		{name: "this line of development, part way", history: recorded(all, last+2, true), pending: len(all) - last - 2},
		{name: "this build's own schema", history: recorded(all, len(all), true)},
		{name: "migrations no release shipped, applied before checksums were recorded", history: recorded(all, last+2, false),
			refused: all[last].Name + ", " + all[last+1].Name},
		{name: "a migration edited after it was applied",
			history: edit(recorded(all, last+2, true), last, func(row *applied) { row.checksum = strings.Repeat("0", 64) }),
			refused: "changed after this database applied them, so it holds an older schema than this build expects: " + all[last].Name},
		{name: "an earlier release", history: recorded(all, last-3, false), refused: "Upgrade this installation to release " + lastRelease + " first"},
		{name: "a newer build", history: append(recorded(all, len(all), true), applied{version: len(all) + 1, name: "999_later.sql", checksum: "x"}),
			refused: "a newer build migrated this database"},
		{name: "another line of development",
			history: edit(recorded(all, last+2, true), last+1, func(row *applied) { row.name = "039_something_else.sql" }),
			refused: "another line of development"},
		{name: "a record with a gap",
			history: append(recorded(all, last, true), applied{version: last + 2, name: all[last+1].Name, checksum: all[last+1].Checksum}),
			refused: "not a sequence"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store, refusals := judge(Postgres, all, tc.history)
			if tc.refused == "" {
				if len(refusals) > 0 || len(store.pending) != tc.pending || len(store.unrecorded) != tc.unrecorded {
					t.Fatalf("pending %d (want %d), unrecorded %d (want %d), refusals %+v", len(store.pending), tc.pending, len(store.unrecorded), tc.unrecorded, refusals)
				}
				if tc.pending > 0 && store.pending[0].Version != len(tc.history)+1 {
					t.Fatalf("the first pending migration is %03d after a record of %d", store.pending[0].Version, len(tc.history))
				}
				return
			}
			if len(refusals) != 1 || len(store.pending)+len(store.unrecorded) > 0 {
				t.Fatalf("expected one refusal and nothing to do, got %+v with %d pending", refusals, len(store.pending))
			}
			if text := refusals[0].Problem + " " + refusals[0].Remedy; !strings.Contains(text, tc.refused) || refusals[0].Subject != "the postgres migration record" {
				t.Fatalf("the refusal does not name %q: %+v", tc.refused, refusals[0])
			}
		})
	}
}
