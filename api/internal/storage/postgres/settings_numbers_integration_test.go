package postgres

import (
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"strings"
	"testing"

	"github.com/ohmyrasp/control-plane/internal/storage/migrations/legacysettings"
)

// The Java agents hold every number of an allowlist as a double and match
// requests against its Double.toString, so 8080 is "8080.0" to them, and the
// conversion must give them those same strings. The legacy rows hold them as
// Postgres stored them, whatever the session prints doubles with.
// ../migrations/legacysettings/testdata/java_double_strings.tsv lists number
// texts with what the agent's own number reading and String.valueOf make of
// them, run on the agents' JDK. A text a release could have stored (the
// writer, encoding/json through a float64, stores its value) converts to that
// string; any other was written by hand, and the upgrade refuses its row.
// Numbers a Java long cannot hold are in the file as NumberFormatException:
// the old API made agents refuse the whole policy for them, and they are left
// out here (the golden upgrade test has one).
func TestSettingsConversionWritesNumbersAsJavaDoes(t *testing.T) {
	body, err := os.ReadFile("../migrations/legacysettings/testdata/java_double_strings.tsv")
	if err != nil {
		t.Fatal(err)
	}
	var written, want, byHand []string
	for _, line := range strings.Split(strings.TrimRight(string(body), "\n"), "\n") {
		text, shown, ok := strings.Cut(line, "\t")
		if !ok {
			t.Fatalf("malformed line %q", line)
		}
		switch {
		case shown == "NumberFormatException":
		case writerStoresItsValue(text):
			written, want = append(written, text), append(want, shown)
		default:
			byHand = append(byHand, text)
		}
	}
	if len(written) < 3000 || len(byHand) < 500 {
		t.Fatalf("%d numbers a release could have stored and %d it could not: the file no longer covers both", len(written), len(byHand))
	}
	for _, session := range []struct {
		name     string
		settings []string
	}{
		{"default session", nil},
		{"extra_float_digits=0", []string{"extra_float_digits=0"}},
	} {
		t.Run(session.name, func(t *testing.T) {
			legacy := newLegacySettings(t, session.settings...)
			legacy.addApplication("app_numbers", "env_numbers")
			legacy.addRow("app_numbers", "", "protection.allowlist", json.RawMessage(`{"enabled":true,"entries":[`+strings.Join(written, ",")+`]}`))
			// A sample of the spellings no release stored, the review's
			// subnormal halfway neighbour among them.
			sample := append([]string{"7.4109846876186981313e-324"}, byHand[:40]...)
			for i, text := range sample {
				app := fmt.Sprintf("app_by_hand_%d", i)
				legacy.addApplication(app, "env_"+app)
				legacy.addRow(app, "", "protection.allowlist", json.RawMessage(`{"enabled":true,"entries":[`+text+`]}`))
			}
			refusals, err := legacysettings.Check(t.Context(), legacy.db)
			if err != nil {
				t.Fatal(err)
			}
			for _, refusal := range refusals {
				if !strings.HasPrefix(refusal.Subject, "setting protection.allowlist of application app_by_hand_") || !strings.Contains(refusal.Problem, "entries holds a number no float64 spells") {
					t.Errorf("unexpected refusal: %s: %s", refusal.Subject, refusal.Problem)
				}
			}
			if len(refusals) != len(sample) {
				t.Errorf("%d of %d allowlists holding a number no release stored are refused", len(refusals), len(sample))
			}
			legacy.exec(`DELETE FROM application_settings WHERE application_id LIKE 'app_by_hand_%'`)
			legacy.convert()

			var got []string
			if err := json.Unmarshal([]byte(legacy.scalar(`SELECT allowlist_entries::text FROM protection_settings WHERE application_id = 'app_numbers' AND environment_id IS NULL`)), &got); err != nil {
				t.Fatal(err)
			}
			if len(got) != len(want) {
				t.Fatalf("converted %d entries, expected %d", len(got), len(want))
			}
			wrong := 0
			for i := range want {
				if got[i] != want[i] {
					if wrong++; wrong <= 20 {
						t.Errorf("%s: converted to %q, the Java agent holds %q", written[i], got[i], want[i])
					}
				}
			}
			if wrong > 20 {
				t.Errorf("... and %d more", wrong-20)
			}
		})
	}
}

// writerStoresItsValue reports whether the API of every release, which
// decoded a request into float64s and stored json.Marshal of them, stores the
// value of this number text.
func writerStoresItsValue(text string) bool {
	var decoded any
	if json.Unmarshal([]byte(text), &decoded) != nil {
		return false
	}
	stored, err := json.Marshal(decoded)
	if err != nil {
		return false
	}
	a, _ := new(big.Rat).SetString(text)
	b, _ := new(big.Rat).SetString(string(stored))
	return a.Cmp(b) == 0
}
