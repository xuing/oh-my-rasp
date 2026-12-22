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
	if len(shipped) != released {
		t.Fatalf("release %s shipped %d migrations and released says %d", lastRelease, len(shipped), released)
	}
	for i, want := range shipped {
		if all[i].Name != want[0] || all[i].Checksum != want[1] {
			t.Errorf("migration %03d is %s with checksum %s, and release %s shipped %s with %s: a released migration never changes",
				i+1, all[i].Name, all[i].Checksum, lastRelease, want[0], want[1])
		}
	}
}
