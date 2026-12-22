package migrations

import (
	"os"
	"strings"
	"testing"
)

// The migrations a release shipped never change: installations ran them, and
// an upgrade records this build's checksums for the ones a release applied
// without recording any. testdata/released.sha256 holds their checksums as
// the newest release's tag has them (testdata/released.sh writes it when a
// release is cut).
func TestReleasedMigrationsAreAsTheReleaseShippedThem(t *testing.T) {
	body, err := os.ReadFile("testdata/released.sha256")
	if err != nil {
		t.Fatal(err)
	}
	var shipped [][2]string
	for _, line := range strings.Split(strings.TrimSpace(string(body)), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 3 || fields[0] != directory {
			t.Fatalf("malformed line %q", line)
		}
		shipped = append(shipped, [2]string{fields[1], fields[2]})
	}
	all, err := List()
	if err != nil {
		t.Fatal(err)
	}
	if len(shipped) < released || len(shipped) > len(all) {
		t.Fatalf("%d migrations are pinned; release %s shipped %d and this build has %d", len(shipped), lastRelease, released, len(all))
	}
	for i, want := range shipped {
		if all[i].Name != want[0] || all[i].Checksum != want[1] {
			t.Errorf("migration %03d is %s with checksum %s, and a release shipped %s with %s: a released migration never changes",
				i+1, all[i].Name, all[i].Checksum, want[0], want[1])
		}
	}
}
