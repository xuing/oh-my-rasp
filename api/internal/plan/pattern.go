package plan

import (
	"fmt"
	"math/bits"
	"regexp/syntax"
	"unicode/utf8"
)

// pattern is a schema's pattern, compiled to the program package regexp
// runs for it. Match runs that program itself, because regexp keeps what
// a match works in (about 45 KB for these patterns, whatever the text) in
// a pool the runtime empties, so what a request's checks allocate there is
// not the request's to bound. Here the instructions a match stands at are
// the bits of one word, which is why a program has at most maxProgram of
// them, and a match allocates nothing.
type pattern struct{ program *syntax.Prog }

const maxProgram = bits.UintSize

func compilePattern(expression string) (*pattern, error) {
	parsed, err := syntax.Parse(expression, syntax.Perl)
	if err != nil {
		return nil, err
	}
	program, err := syntax.Compile(parsed.Simplify())
	if err != nil {
		return nil, err
	}
	if len(program.Inst) > maxProgram {
		return nil, fmt.Errorf("it compiles to %d instructions, and a pattern is matched in at most %d", len(program.Inst), maxProgram)
	}
	return &pattern{program}, nil
}

// match reports whether a part of text matches the pattern, as
// regexp.Match does, in time in proportion to the text.
func (p *pattern) match(text []byte) bool {
	// waiting are the instructions reached by the character before at.
	var waiting uint
	before := rune(-1)
	for at := 0; ; {
		char, width := rune(-1), 0
		if at < len(text) {
			char, width = utf8.DecodeRune(text[at:])
		}
		here := syntax.EmptyOpContext(before, char)
		// A match may start at any character, so the program's start is
		// reached at each. reached is cleared of an instruction as it is
		// followed, and seen keeps it from being reached again.
		reached := waiting | 1<<p.program.Start
		seen := reached
		waiting = 0
		for reached != 0 {
			pc := bits.TrailingZeros(reached)
			reached &^= 1 << pc
			var next uint
			switch inst := &p.program.Inst[pc]; inst.Op {
			case syntax.InstMatch:
				return true
			case syntax.InstAlt, syntax.InstAltMatch:
				next = 1<<inst.Out | 1<<inst.Arg
			case syntax.InstCapture, syntax.InstNop:
				next = 1 << inst.Out
			case syntax.InstEmptyWidth:
				if syntax.EmptyOp(inst.Arg)&^here == 0 {
					next = 1 << inst.Out
				}
			case syntax.InstRune, syntax.InstRune1, syntax.InstRuneAny, syntax.InstRuneAnyNotNL:
				if width > 0 && inst.MatchRune(char) {
					waiting |= 1 << inst.Out
				}
			}
			reached |= next &^ seen
			seen |= next
		}
		if width == 0 {
			return false
		}
		before, at = char, at+width
	}
}
