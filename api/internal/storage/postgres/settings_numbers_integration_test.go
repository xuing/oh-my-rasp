package postgres

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// The Java agents hold every number of an allowlist as a double and match
// requests against its Double.toString, so 8080 is "8080.0" to them, and the
// conversion must give them those same strings. testdata/java_double_strings.tsv
// lists number texts with what the agent's own number reading and String.valueOf
// make of them (java-agent's SimpleJson, run on JDK 25 by
// testdata/settings_upgrade/NumberReadings.java): the edges of the plain and the
// scientific notation, powers of two and ten, subnormals, where Java's two
// digit minimum picks a different number than the shortest digits, and random
// doubles in several spellings. Numbers a Java long cannot hold are in the file
// as NumberFormatException: the old API made agents refuse the whole policy for
// them, which no stored string can reproduce, and they are left out here.
func TestSettingsConversionWritesNumbersAsJavaDoes(t *testing.T) {
	body, err := os.ReadFile("testdata/java_double_strings.tsv")
	if err != nil {
		t.Fatal(err)
	}
	var texts, want []string
	for _, line := range strings.Split(strings.TrimRight(string(body), "\n"), "\n") {
		text, shown, ok := strings.Cut(line, "\t")
		if !ok {
			t.Fatalf("malformed line %q", line)
		}
		if shown == "NumberFormatException" {
			continue
		}
		texts, want = append(texts, text), append(want, shown)
	}
	if len(texts) < 4000 {
		t.Fatalf("only %d numbers in the golden file", len(texts))
	}

	legacy := newLegacySettings(t)
	legacy.addApplication("app_numbers", "env_numbers")
	legacy.addRow("app_numbers", "", "protection.allowlist", json.RawMessage(`{"enabled":true,"entries":[`+strings.Join(texts, ",")+`]}`))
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
				t.Errorf("%s: converted to %q, the Java agent holds %q", texts[i], got[i], want[i])
			}
		}
	}
	if wrong > 20 {
		t.Errorf("... and %d more", wrong-20)
	}
}
