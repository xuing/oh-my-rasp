// Package preflight is what the checks that run before an upgrade's first
// write say: an upgrade leaves every agent doing what it did, or it refuses
// before it writes anything, with a report an operator can act on.
package preflight

import (
	"context"
	"database/sql"
	"strings"
)

// A Refusal is one thing in an installation that this build cannot carry over
// unchanged: what it is, why not, and what the operator does about it.
type Refusal struct {
	Subject string `json:"subject"`
	Problem string `json:"problem"`
	Remedy  string `json:"remedy"`
}

// Refused is the error of an upgrade that stopped: before its first write
// when the checks ran ahead of it, and inside a migration's transaction,
// which then rolls back, when what a check had passed changed underneath. It
// lists the refusals; whoever returns it says what was and was not written.
type Refused []Refusal

func (r Refused) Error() string {
	var out strings.Builder
	out.WriteString("refused:")
	for _, refusal := range r {
		out.WriteString("\n- " + refusal.Subject + ": " + refusal.Problem + "\n  " + refusal.Remedy)
	}
	return out.String()
}

// Reader runs the statements a check reads an installation with.
type Reader interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}
