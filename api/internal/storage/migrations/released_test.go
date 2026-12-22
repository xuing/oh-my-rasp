package migrations

import (
	"os"
	"strings"
	"testing"
)

// The migrations a release shipped never change: installations ran them, and
// an upgrade records this build's checksums for the ones a release applied
// without recording any. testdata/released.sha256 holds their checksums as
// the release's tag has them (testdata/released.sh writes it when a release
// is cut, together with lastRelease and released).
func TestReleasedMigrationsAreAsTheReleaseShippedThem(t *testing.T) {
	body, err := os.ReadFile("testdata/released.sha256")
	if err != nil {
		t.Fatal(err)
	}
	shipped := map[Dialect][][2]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(body)), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 3 {
			t.Fatalf("malformed line %q", line)
		}
		shipped[Dialect(fields[0])] = append(shipped[Dialect(fields[0])], [2]string{fields[1], fields[2]})
	}
	for _, dialect := range []Dialect{Postgres, ClickHouse} {
		all, err := List(dialect)
		if err != nil {
			t.Fatal(err)
		}
		if len(shipped[dialect]) != released[dialect] {
			t.Fatalf("%s: release %s shipped %d migrations and released says %d", dialect, lastRelease, len(shipped[dialect]), released[dialect])
		}
		for i, want := range shipped[dialect] {
			if all[i].Name != want[0] || all[i].Checksum != want[1] {
				t.Errorf("%s: migration %03d is %s with checksum %s, and release %s shipped %s with %s: a released migration never changes",
					dialect, i+1, all[i].Name, all[i].Checksum, lastRelease, want[0], want[1])
			}
		}
	}
}
