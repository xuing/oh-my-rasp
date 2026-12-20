package plan

import (
	"errors"
	"io"
	"unicode/utf16"
	"unicode/utf8"
)

// Malformed is a body that is not one JSON document; it answers
// invalid_json with its text.
type Malformed string

func (e Malformed) Error() string { return string(e) }

const (
	ErrMissingBody    Malformed = "Request body is required."
	ErrUnreadableBody Malformed = "Request body could not be read."
	ErrNotJSON        Malformed = "Request body is not valid JSON."
	ErrSecondDocument Malformed = "Request body must contain a single JSON value."
)

// OverLimit is a body larger than its operation takes, in bytes, values or
// depth (Limits); it answers batch_too_large with its text. Nothing of the
// body is read past the bound.
type OverLimit string

func (e OverLimit) Error() string { return string(e) }

const (
	ErrTooManyBytes  OverLimit = "Request body exceeds the maximum size."
	ErrTooManyValues OverLimit = "Request body holds more JSON values than this operation takes."
	ErrTooDeep       OverLimit = "Request body nests deeper than this operation takes."
)

// firstRead is the buffer a body is first read into. It grows only for a
// token longer than itself, and never past the body's limit.
const firstRead = 4 << 10

// errEnd is the end of the body where more of it was asked for.
var errEnd = errors.New("the body ended")

// scanner reads the tokens of one JSON document from a body, at most limit
// bytes of it, through one buffer: the token being read is always whole in
// buf, so a string is at most the body's limit and needs no second copy.
type scanner struct {
	src io.Reader
	// buf[r:w] is read from the body and not yet taken.
	buf   []byte
	r, w  int
	limit int64
	taken int64
	ended bool
}

// newScanner reads src, a body of declared bytes (-1 when it does not
// say), which may be at most limit.
func newScanner(src io.Reader, limit int64, declared int64) scanner {
	if declared >= 0 && declared < limit {
		limit = declared
	}
	return scanner{src: src, buf: make([]byte, min(firstRead, limit+1)), limit: limit}
}

// more reads more of the body after buf[:w], first moving buf[keep:w] to
// the buffer's start, and returns how far it moved. It fails with errEnd at
// the end of the body.
func (s *scanner) more(keep int) (moved int, err error) {
	if s.ended {
		return 0, errEnd
	}
	if keep > 0 {
		copy(s.buf, s.buf[keep:s.w])
		s.r, s.w, moved = s.r-keep, s.w-keep, keep
	}
	if s.w == len(s.buf) {
		// The buffer doubles, and once that is a quarter of the body it
		// takes all of it: what it outgrows is then under half of what
		// it ends as (Body.Cost).
		size := 2 * int64(len(s.buf))
		if size >= (s.limit+1)/4 {
			size = s.limit + 1
		}
		grown := make([]byte, size)
		copy(grown, s.buf)
		s.buf = grown
	}
	for range 100 {
		// One byte past the limit says the body is over it; no more of
		// it is read.
		n, err := s.src.Read(s.buf[s.w:min(int64(len(s.buf)), int64(s.w)+s.limit+1-s.taken)])
		s.w, s.taken = s.w+n, s.taken+int64(n)
		switch {
		case s.taken > s.limit:
			return moved, ErrTooManyBytes
		case err == io.EOF:
			s.ended = true
			if n == 0 {
				return moved, errEnd
			}
			return moved, nil
		case err != nil:
			return moved, ErrUnreadableBody
		case n > 0:
			return moved, nil
		}
	}
	return moved, ErrUnreadableBody
}

// take takes the byte next returned.
func (s *scanner) take() { s.r++ }

// next is the next byte of the body that is not white space, which it does
// not take. It fails with errEnd when only white space is left.
func (s *scanner) next() (byte, error) {
	for {
		for ; s.r < s.w; s.r++ {
			switch c := s.buf[s.r]; c {
			case ' ', '\t', '\r', '\n':
			default:
				return c, nil
			}
		}
		if _, err := s.more(s.r); err != nil {
			return 0, err
		}
	}
}

// end reads the rest of the body, which may hold only white space.
func (s *scanner) end() error {
	switch _, err := s.next(); err {
	case errEnd:
		return nil
	case nil:
		return ErrSecondDocument
	default:
		return err
	}
}

// text reads the string whose opening quote is next. The text is valid
// until the scanner reads on. storable is false for text no store can hold:
// bytes that are not UTF-8, a NUL, or half of a UTF-16 surrogate pair,
// which reads as U+FFFD.
func (s *scanner) text() (text []byte, storable bool, err error) {
	start, end, escaped, err := s.quoted()
	if err != nil {
		return nil, false, err
	}
	s.r = end + 1
	return unquote(s.buf[start+1:end], escaped)
}

// name reads the member name whose opening quote is next, as text reads a
// string, and the colon after it.
func (s *scanner) name() (text []byte, storable bool, err error) {
	start, end, escaped, err := s.quoted()
	if err != nil {
		return nil, false, err
	}
	for i := end + 1; ; i++ {
		for i >= s.w {
			moved, err := s.more(start)
			if err != nil {
				return nil, false, notJSON(err)
			}
			start, end, i = start-moved, end-moved, i-moved
		}
		switch s.buf[i] {
		case ' ', '\t', '\r', '\n':
			continue
		case ':':
			s.r = i + 1
			return unquote(s.buf[start+1:end], escaped)
		}
		return nil, false, ErrNotJSON
	}
}

// quoted finds the string whose opening quote is next: buf[start] is that
// quote and buf[end] the one that closes it, and nothing of it is taken.
func (s *scanner) quoted() (start int, end int, escaped bool, err error) {
	start, end = s.r, s.r+1
	for {
		// An escape is read with the byte it escapes, which may be a quote.
		if end >= s.w || s.buf[end] == '\\' && end+1 >= s.w {
			moved, err := s.more(start)
			if err != nil {
				return 0, 0, false, notJSON(err)
			}
			start, end = start-moved, end-moved
			continue
		}
		switch c := s.buf[end]; {
		case c == '"':
			return start, end, escaped, nil
		case c < 0x20:
			return 0, 0, false, ErrNotJSON
		case c == '\\':
			escaped = true
			end += 2
		default:
			end++
		}
	}
}

// unquote is the text raw, the inside of a JSON string, spells.
func unquote(raw []byte, escaped bool) (text []byte, storable bool, err error) {
	if !escaped {
		return raw, utf8.Valid(raw), nil
	}
	return unescape(raw)
}

// unescape writes raw, the inside of a JSON string that holds escapes, as
// the text it spells, in place: no escape is shorter than what it spells.
func unescape(raw []byte) (text []byte, storable bool, err error) {
	storable = true
	w := 0
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c != '\\' {
			raw[w] = c
			w++
			continue
		}
		i++
		switch raw[i] {
		case '"', '\\', '/':
			c = raw[i]
		case 'b':
			c = '\b'
		case 'f':
			c = '\f'
		case 'n':
			c = '\n'
		case 'r':
			c = '\r'
		case 't':
			c = '\t'
		case 'u':
			unit, ok := hexUnit(raw[i+1:])
			if !ok {
				return nil, false, ErrNotJSON
			}
			i += 4
			if utf16.IsSurrogate(unit) {
				low, paired := rune(0), false
				if unit < 0xDC00 && i+2 < len(raw) && raw[i+1] == '\\' && raw[i+2] == 'u' {
					low, paired = hexUnit(raw[i+3:])
					paired = paired && low >= 0xDC00 && low <= 0xDFFF
				}
				if paired {
					unit, i = utf16.DecodeRune(unit, low), i+6
				} else {
					unit, storable = utf8.RuneError, false
				}
			}
			storable = storable && unit != 0
			w += utf8.EncodeRune(raw[w:i+1], unit)
			continue
		default:
			return nil, false, ErrNotJSON
		}
		raw[w] = c
		w++
	}
	return raw[:w], storable && utf8.Valid(raw[:w]), nil
}

func hexUnit(digits []byte) (rune, bool) {
	if len(digits) < 4 {
		return 0, false
	}
	unit := rune(0)
	for _, c := range digits[:4] {
		switch {
		case c >= '0' && c <= '9':
			c -= '0'
		case c >= 'a' && c <= 'f':
			c -= 'a' - 10
		case c >= 'A' && c <= 'F':
			c -= 'A' - 10
		default:
			return 0, false
		}
		unit = unit<<4 | rune(c)
	}
	return unit, true
}

// number reads the number whose first byte is next. Its text is valid
// until the scanner reads on.
func (s *scanner) number() ([]byte, error) {
	start, i := s.r, s.r
	// at is the byte at i, 0 at the end of the body.
	at := func() (byte, error) {
		for i >= s.w {
			moved, err := s.more(start)
			if err == errEnd {
				return 0, nil
			} else if err != nil {
				return 0, err
			}
			start, i = start-moved, i-moved
		}
		return s.buf[i], nil
	}
	digits := func() (int, error) {
		n := 0
		for {
			c, err := at()
			if err != nil || c < '0' || c > '9' {
				return n, err
			}
			i, n = i+1, n+1
		}
	}
	c, err := at()
	if c == '-' {
		i++
		c, err = at()
	}
	switch {
	case err != nil:
		return nil, err
	case c == '0':
		i++
	default:
		if n, err := digits(); err != nil || n == 0 {
			return nil, notJSON(err)
		}
	}
	if c, err = at(); err != nil {
		return nil, err
	}
	if c == '.' {
		i++
		if n, err := digits(); err != nil || n == 0 {
			return nil, notJSON(err)
		}
		if c, err = at(); err != nil {
			return nil, err
		}
	}
	if c == 'e' || c == 'E' {
		i++
		if c, err = at(); err != nil {
			return nil, err
		}
		if c == '+' || c == '-' {
			i++
		}
		if n, err := digits(); err != nil || n == 0 {
			return nil, notJSON(err)
		}
	}
	s.r = i
	return s.buf[start:i], nil
}

// literal reads word, one of true, false and null, whose first byte is
// next.
func (s *scanner) literal(word string) error {
	for s.w-s.r < len(word) {
		if _, err := s.more(s.r); err != nil {
			return notJSON(err)
		}
	}
	if string(s.buf[s.r:s.r+len(word)]) != word {
		return ErrNotJSON
	}
	s.r += len(word)
	return nil
}

// notJSON is err as the refusal of a body that breaks off or is not JSON:
// one that ends inside its document is not valid JSON, and a body over its
// limit or unreadable stays what it is.
func notJSON(err error) error {
	if err == nil || err == errEnd {
		return ErrNotJSON
	}
	return err
}
