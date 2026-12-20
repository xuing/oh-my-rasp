package httpapi

import (
	"errors"
	"net/http"
	"strings"
	"time"
	"unicode"
)

// exportIdleTimeout is how long a client may take to accept the next chunk of
// a streamed download before the response is dropped. The server has no
// overall write timeout, so without it a client that stops reading holds the
// store's database connection for as long as it likes.
var exportIdleTimeout = 30 * time.Second

// idleDeadlineWriter writes a streamed response with a write deadline armed
// around each write or flush and cleared right after it, so the deadline
// measures how long the client takes to accept bytes and never the time the
// server spends waiting for the store: a slow database between two chunks
// cannot trip it, and an expired deadline cannot be revived on every
// transport. A write that finds the client stalled fails, which ends the
// stream and releases whatever it was reading from.
type idleDeadlineWriter struct {
	w          http.ResponseWriter
	controller *http.ResponseController
}

func newIdleDeadlineWriter(w http.ResponseWriter) *idleDeadlineWriter {
	return &idleDeadlineWriter{w: w, controller: http.NewResponseController(reportingWriter(w))}
}

// reportingWriter is the writer that flushes with an error. The request
// logger wraps the response in a type whose void Flush makes
// http.ResponseController report success whatever the connection did, so
// flushing goes to the first writer under the wrappers that can fail.
func reportingWriter(w http.ResponseWriter) http.ResponseWriter {
	for current := w; ; {
		if _, ok := current.(interface{ FlushError() error }); ok {
			return current
		}
		wrapper, ok := current.(interface{ Unwrap() http.ResponseWriter })
		if !ok {
			return w
		}
		current = wrapper.Unwrap()
	}
}

// within runs one write or flush under the deadline. A writer that has no
// deadlines (test recorders) has no connection to stall; any other failure to
// set one fails the response.
func (d *idleDeadlineWriter) within(operation func() error) error {
	if err := d.controller.SetWriteDeadline(time.Now().Add(exportIdleTimeout)); err != nil && !errors.Is(err, http.ErrNotSupported) {
		return err
	}
	err := operation()
	if clearErr := d.controller.SetWriteDeadline(time.Time{}); clearErr != nil && !errors.Is(clearErr, http.ErrNotSupported) && err == nil {
		err = clearErr
	}
	return err
}

func (d *idleDeadlineWriter) Write(p []byte) (n int, err error) {
	err = d.within(func() (writeErr error) {
		n, writeErr = d.w.Write(p)
		return writeErr
	})
	return n, err
}

// finish pushes out what the server still buffers, so a failure of the last
// bytes to reach the client is reported.
func (d *idleDeadlineWriter) finish() error {
	err := d.within(d.controller.Flush)
	if errors.Is(err, http.ErrNotSupported) {
		return nil
	}
	return err
}

// csvText keeps a spreadsheet from running a stored or reported value as a formula. A
// cell is read as one when its first character after any leading whitespace
// and control characters is =, +, - or @ (importers strip those first), and a
// cell that starts with a tab or a carriage return is refused outright. The
// value is prefixed with an apostrophe, which spreadsheets show as plain
// text, and is otherwise kept as it is.
func csvText(value string) string {
	if value == "" {
		return value
	}
	if value[0] == '\t' || value[0] == '\r' {
		return "'" + value
	}
	for _, r := range value {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			continue
		}
		if strings.ContainsRune("=+-@", r) {
			return "'" + value
		}
		break
	}
	return value
}
