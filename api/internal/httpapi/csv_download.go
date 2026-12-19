package httpapi

import (
	"errors"
	"net/http"
	"time"
)

// exportIdleTimeout is how long a client may take to accept the next chunk of
// a streamed download before the response is dropped. The server has no
// overall write timeout, so without it a client that stops reading holds the
// store's database connection for as long as it likes.
var exportIdleTimeout = 30 * time.Second

// idleDeadlineWriter writes a streamed response and moves the connection's
// write deadline out before every write, so the deadline measures progress,
// not the length of the whole download. A write that finds the client stalled
// fails, which ends the stream and releases whatever it was reading from.
type idleDeadlineWriter struct {
	w          http.ResponseWriter
	controller *http.ResponseController
}

func newIdleDeadlineWriter(w http.ResponseWriter) *idleDeadlineWriter {
	return &idleDeadlineWriter{w: w, controller: http.NewResponseController(w)}
}

func (d *idleDeadlineWriter) Write(p []byte) (int, error) {
	// Not every writer supports deadlines (test recorders do not); those have
	// no connection to stall.
	_ = d.controller.SetWriteDeadline(time.Now().Add(exportIdleTimeout))
	return d.w.Write(p)
}

// finish pushes out what the server still buffers, under the same deadline,
// and lifts the deadline so it does not outlive the response on a kept-alive
// connection.
func (d *idleDeadlineWriter) finish() error {
	_ = d.controller.SetWriteDeadline(time.Now().Add(exportIdleTimeout))
	defer func() { _ = d.controller.SetWriteDeadline(time.Time{}) }()
	if err := d.controller.Flush(); err != nil && !errors.Is(err, http.ErrNotSupported) {
		return err
	}
	return nil
}
