package legacysettings

import (
	"math"
	"os"
	"strconv"
	"strings"
	"testing"
)

// testdata/java_double_strings.tsv holds number texts with what the Java
// agent holds for each (java-agent's number reading and String.valueOf, run on
// the agents' JDK by generate-doubles.sh): the borders of the plain and the
// scientific notation, powers of two and ten, subnormals, the halfway points
// the review named, and random doubles in several spellings. A text that
// parses to a double prints as that double does, so each line checks
// javaNumber of the float64 strconv reads.
func TestJavaNumbersPrintAsTheJavaAgentsHoldThem(t *testing.T) {
	body, err := os.ReadFile("testdata/java_double_strings.tsv")
	if err != nil {
		t.Fatal(err)
	}
	checked, wrong := 0, 0
	for _, line := range strings.Split(strings.TrimRight(string(body), "\n"), "\n") {
		text, java, ok := strings.Cut(line, "\t")
		if !ok {
			t.Fatalf("malformed line %q", line)
		}
		f, err := strconv.ParseFloat(text, 64)
		switch {
		case java == "NumberFormatException":
			continue // a long Java could not hold: the agent refused the policy
		case err != nil:
			// Past the largest double: no float64 holds it, and no release
			// stored it.
			if java != "Infinity" && java != "-Infinity" {
				t.Errorf("%s: strconv refuses it (%v), Java holds %s", text, err, java)
			}
			continue
		}
		checked++
		if got := javaNumber(f); got != java {
			if wrong++; wrong <= 20 {
				t.Errorf("%s: javaNumber gives %q, the Java agent holds %q", text, got, java)
			}
		}
	}
	if wrong > 20 {
		t.Errorf("... and %d more", wrong-20)
	}
	if checked < 4000 {
		t.Fatalf("only %d numbers checked", checked)
	}
}

// encoding/json writes -0 as the integer text "-0", which the agents read as
// the long 0: the sign is gone before Double.toString sees it.
func TestNegativeZeroReachedTheAgentsAsZero(t *testing.T) {
	if got := javaNumber(math.Copysign(0, -1)); got != "0.0" {
		t.Errorf("javaNumber(-0) = %q, want 0.0", got)
	}
	if got := doubleToString(math.Copysign(0, -1)); got != "-0.0" {
		t.Errorf("doubleToString(-0) = %q, want Double.toString's -0.0", got)
	}
}

func TestJavaStringsOfListsAndObjects(t *testing.T) {
	for _, c := range []struct {
		value any
		want  string
	}{
		{[]any{"a", 1.0, nil, true, []any{}}, "[a, 1.0, null, true, []]"},
		// Members in the order encoding/json sent them: by key, byte by byte.
		{map[string]any{"b": 2.0, "a": map[string]any{"Z": "x", "_": false}, "é": nil}, "{a={Z=x, _=false}, b=2.0, é=null}"},
		{1e7, "1.0E7"},
		{9.3e18, "9.3E18"}, // past a long: the agent refused the policy before
	} {
		if got := javaString(c.value); got != c.want {
			t.Errorf("javaString(%v) = %q, want %q", c.value, got, c.want)
		}
	}
}

func TestJavaReadsModeAndFlagsWithItsOwnTrimAndCase(t *testing.T) {
	for _, c := range []struct {
		value any
		mode  string
		flag  bool
	}{
		{"ENFORCE", "enforce", false},
		{" enforce", "monitor", false}, // equalsIgnoreCase does not trim
		{"enforce\u212a", "monitor", false},
		{" TRUE\t", "monitor", true},     // the flags are trimmed first
		{"\u00a0true", "monitor", false}, // String.trim stops at U+0020
		{"tru\u212a", "monitor", false},
		{true, "monitor", true},
		{1.0, "monitor", false},
		{nil, "monitor", false},
	} {
		if got := javaMode(c.value); got != c.mode {
			t.Errorf("javaMode(%q) = %s, want %s", c.value, got, c.mode)
		}
		if got := javaFlag(c.value); got != c.flag {
			t.Errorf("javaFlag(%q) = %v, want %v", c.value, got, c.flag)
		}
	}
}
