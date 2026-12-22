package storetest

import (
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
)

// EventTime is a time a scenario states, as the event time a report of it
// becomes: truncated to the microsecond.
func EventTime(at time.Time) control.EventTime {
	reported, err := control.ReportedEventTime(&at)
	if err != nil {
		panic(err)
	}
	return reported
}
