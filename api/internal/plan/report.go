package plan

import (
	"bytes"
	"slices"
	"strconv"
	"strings"

	"github.com/ohmyrasp/control-plane/internal/control"
)

const (
	// MaxReportedFields and MaxReportedPointerBytes bound the failures one
	// refusal lists, and the pointer text that names them: a body within
	// its limits can still break the contract at every value, and its
	// member names can be long. Past either bound the refusal says it
	// lists only some (fields_truncated).
	MaxReportedFields       = 100
	MaxReportedPointerBytes = 16 << 10
)

// Report gathers the members a request breaks its contract at. It lists at
// most MaxReportedFields failures and MaxReportedPointerBytes of pointer
// text, and says so when a failure is not listed. That a member failed is
// kept apart from the list, so a request whose failures are none of them
// listed is refused all the same.
type Report struct {
	fields       []control.FieldError
	pointerBytes int
	failures     int
	truncated    bool
}

// Add reports that the member at pointer failed with code.
func (r *Report) Add(pointer string, code string, message string) {
	r.add([]byte(pointer), code, message)
}

func (r *Report) add(pointer []byte, code string, message string) {
	r.failures++
	if len(r.fields) == MaxReportedFields || r.pointerBytes+len(pointer) > MaxReportedPointerBytes {
		r.truncated = true
		return
	}
	r.fields = append(r.fields, control.FieldError{Path: string(pointer), Code: code, Message: message})
	r.pointerBytes += len(pointer)
}

// unlisted reports a failure at a pointer too long for any refusal to list.
func (r *Report) unlisted() {
	r.failures++
	r.truncated = true
}

// reportMark is how much a report listed, and whether it said it lists
// only some, at one point of a body.
type reportMark struct {
	listed, pointerBytes int
	truncated            bool
}

func (r *Report) mark() reportMark {
	return reportMark{listed: len(r.fields), pointerBytes: r.pointerBytes, truncated: r.truncated}
}

// withdraw forgets the members listed since mark: a collection refused
// whole is one failure, not one per value inside it. A body is read in
// order, so they are all inside it.
func (r *Report) withdraw(since reportMark) {
	r.fields, r.pointerBytes, r.truncated = r.fields[:since.listed], since.pointerBytes, since.truncated
}

// Err is the refusal the report makes, nil when nothing failed: its
// members sorted by pointer, each with the first failure found at it.
func (r *Report) Err() error {
	if r.failures == 0 {
		return nil
	}
	fields := slices.Clone(r.fields)
	slices.SortStableFunc(fields, func(a, b control.FieldError) int { return strings.Compare(a.Path, b.Path) })
	fields = slices.CompactFunc(fields, func(a, b control.FieldError) bool { return a.Path == b.Path })
	return control.ValidationError{Fields: fields, Truncated: r.truncated}
}

// path is the JSON pointer of the value being read, written as the reader
// enters each member and item and cut back as it leaves, so a failure's
// pointer is at hand without walking back to the document.
type path struct {
	text []byte
	// beyond counts the bytes of the pointer past MaxReportedPointerBytes,
	// which are not kept: no refusal lists a pointer that long.
	beyond int
}

type pathMark struct{ length, beyond int }

// enter adds token, a pointer token already escaped and led by its slash.
func (p *path) enter(token []byte) pathMark {
	at := pathMark{length: len(p.text), beyond: p.beyond}
	if p.beyond > 0 || len(p.text)+len(token) > MaxReportedPointerBytes {
		p.beyond += len(token)
	} else {
		p.text = append(p.room(len(token)), token...)
	}
	return at
}

// enterName adds a member name as given.
func (p *path) enterName(name []byte) pathMark {
	at := pathMark{length: len(p.text), beyond: p.beyond}
	size := 1 + len(name) + bytes.Count(name, []byte("~")) + bytes.Count(name, []byte("/"))
	if p.beyond > 0 || len(p.text)+size > MaxReportedPointerBytes {
		p.beyond += size
		return at
	}
	p.text = append(p.room(size), '/')
	for _, c := range name {
		switch c {
		case '~':
			p.text = append(p.text, "~0"...)
		case '/':
			p.text = append(p.text, "~1"...)
		default:
			p.text = append(p.text, c)
		}
	}
	return at
}

func (p *path) enterIndex(i int) pathMark {
	var token [21]byte
	return p.enter(strconv.AppendInt(append(token[:0], '/'), int64(i), 10))
}

// room is the pointer with room for size bytes more, in a buffer that
// doubles up to the longest pointer kept, so growing it allocates at most
// twice that.
func (p *path) room(size int) []byte {
	if len(p.text)+size <= cap(p.text) {
		return p.text
	}
	grown := min(max(2*cap(p.text), len(p.text)+size, 64), MaxReportedPointerBytes)
	return append(make([]byte, 0, grown), p.text...)
}

func (p *path) leave(at pathMark) {
	p.text, p.beyond = p.text[:at.length], at.beyond
}

// Pointer is the JSON pointer of the member or parameter name of a request:
// /<name>.
func Pointer(name string) string {
	return "/" + strings.NewReplacer("~", "~0", "/", "~1").Replace(name)
}
