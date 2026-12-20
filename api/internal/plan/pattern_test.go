package plan

import (
	"regexp"
	"testing"
)

// A pattern is matched by the plan's own run of the program package regexp
// compiles for it. This holds the run to regexp's: every pattern of the
// contract, and patterns that use each kind of instruction a program has,
// give regexp's answer on every text of up to four characters drawn from
// those that the patterns tell apart, and allocate nothing as they do.
func TestAPatternMatchesAsRegexpDoesWithoutAllocating(t *testing.T) {
	patterns := map[string]bool{}
	doc := contract(t)
	for _, schema := range doc.Components.Schemas {
		if schema.Value.Pattern != "" {
			patterns[schema.Value.Pattern] = true
		}
		for _, property := range schema.Value.Properties {
			if property.Value.Pattern != "" {
				patterns[property.Value.Pattern] = true
			}
		}
	}
	if len(patterns) < 6 {
		t.Fatalf("the contract's schemas hold %d patterns, expected its six", len(patterns))
	}
	for _, pattern := range []string{
		``, `a`, `^$`, `^a$`, `a$`, `^a`, `a|b1`, `(a|b)*1$`, `^(?:a|ab)(?:b|1)$`, `a*?b`, `a.b`, `(?s)a.b`, `(?i)AB`, `(?i)^é$`,
		`(?m)^a$`, `(?m)b$`, `\ba\b`, `\Ba`, `a\B`, `\b`, `^\pL+$`, `[^a]`, `^[a-b1]{2,3}$`, `^(a?){3}b$`, `(a*)*b`, `\A.\z`, `^(\S+ )*\S+$`, `é$`, `^\x{1F600}`,
	} {
		patterns[pattern] = true
	}

	alphabet := []string{"a", "b", "A", "1", "v", ".", "-", "+", "&", " ", "\n", "/", ":", "é", "\U0001F600", "\x1f", "\x7f", "_"}
	var texts []string
	last := []string{""}
	for range 4 {
		var longer []string
		for _, text := range last {
			for _, char := range alphabet {
				longer = append(longer, text+char)
			}
		}
		texts = append(texts, last...)
		last = longer
	}
	texts = append(texts, last...)
	texts = append(texts, "http://a", "https://a", "xhttps://", "htt://", "v1.2.3-rc.1+build", "1.2.3.4", "a&&b", "a&b&", "\xff", "a\xffb")

	for expression := range patterns {
		theirs := regexp.MustCompile(expression)
		ours, err := compilePattern(expression)
		if err != nil {
			t.Errorf("%q: %v", expression, err)
			continue
		}
		differ := 0
		for _, text := range texts {
			if got, want := ours.match([]byte(text)), theirs.MatchString(text); got != want {
				if differ++; differ <= 5 {
					t.Errorf("%q on %q: matched %t, regexp says %t", expression, text, got, want)
				}
			}
		}
		text := []byte("https://example.test/a-b.c&d é\n")
		if allocations := testing.AllocsPerRun(10, func() { ours.match(text) }); allocations != 0 {
			t.Errorf("%q: a match allocated %v times", expression, allocations)
		}
	}
	t.Logf("%d patterns on %d texts", len(patterns), len(texts))
}
