package httpapi

import (
	"cmp"
	"context"
	"encoding/csv"
	"encoding/json"
	"iter"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/generated"
)

// auditFilter is the filter the contract's query parameters name.
func auditFilter(actorID, action, resource *string, from, to *time.Time) (control.AuditFilter, error) {
	return control.AuditFilter{
		ActorID:  stringFromPointer(actorID),
		Action:   stringFromPointer(action),
		Resource: stringFromPointer(resource),
		From:     from,
		To:       to,
	}.Normalize()
}

func (s *strictServer) ListAuditLogs(ctx context.Context, request generated.ListAuditLogsRequestObject) (generated.ListAuditLogsResponseObject, error) {
	p := request.Params
	filter, err := auditFilter(p.ActorId, p.Action, p.Resource, p.From, p.To)
	if err != nil {
		return nil, err
	}
	limit, err := control.AuditPageSize(p.Limit)
	if err != nil {
		return nil, err
	}
	var after *control.AuditCursor
	if cursor := stringFromPointer(p.Cursor); cursor != "" {
		position, err := control.DecodeAuditCursor(cursor, filter)
		if err != nil {
			return nil, err
		}
		after = &position
	}
	page, err := s.server.store.ListAuditLogs(ctx, filter, after, limit)
	if err != nil {
		return nil, err
	}
	response := generated.ListAuditLogs200JSONResponse{Items: make([]generated.AuditLog, 0, len(page.Items))}
	for _, entry := range page.Items {
		response.Items = append(response.Items, openAPIAuditLog(entry))
	}
	if page.Next != nil {
		next := page.Next.Encode(filter)
		response.NextCursor = &next
	}
	return response, nil
}

func (s *strictServer) GetAuditLog(ctx context.Context, request generated.GetAuditLogRequestObject) (generated.GetAuditLogResponseObject, error) {
	entry, err := s.server.store.GetAuditLog(ctx, request.AuditLogID)
	if err != nil {
		return nil, err
	}
	return generated.GetAuditLog200JSONResponse(openAPIAuditLog(entry)), nil
}

func openAPIAuditLog(entry control.AuditLog) generated.AuditLog {
	out := generated.AuditLog{
		Id:        entry.ID,
		Actor:     openAPIActor(entry.Actor),
		Action:    entry.Action,
		Resource:  entry.Resource,
		CreatedAt: entry.CreatedAt,
	}
	if len(entry.Details) > 0 {
		out.Details = &entry.Details
	}
	return out
}

// openAPIActor names an actor by the members it has: a system has no id, and
// a user or agent whose account is gone has an id and nothing else.
func openAPIActor(actor control.RecordedActor) generated.Actor {
	out := generated.Actor{Kind: generated.ActorKind(actor.Kind)}
	for _, member := range []struct {
		to   **string
		from string
	}{{&out.Id, actor.ID}, {&out.Email, actor.Email}, {&out.Name, actor.Name}} {
		if member.from != "" {
			text := member.from
			*member.to = &text
		}
	}
	return out
}

func (s *strictServer) ExportAuditLogs(ctx context.Context, request generated.ExportAuditLogsRequestObject) (generated.ExportAuditLogsResponseObject, error) {
	p := request.Params
	filter, err := auditFilter(p.ActorId, p.Action, p.Resource, p.From, p.To)
	if err != nil {
		return nil, err
	}
	export, err := s.server.store.ExportAuditLogs(ctx, filter, control.AuditExportCap)
	if err != nil {
		return nil, err
	}
	return auditExportResponse{export: export}, nil
}

var auditCSVHeader = []string{"id", "created_at", "actor_kind", "actor_id", "actor_name", "actor_email", "action", "resource", "details"}

// auditExportResponse streams the entries of an export as CSV, one row at a
// time with nothing held but the row, from the snapshot the store opened. It
// is its own response type so rows reach the client as the store yields them
// and the response can end early when the snapshot fails.
type auditExportResponse struct {
	export control.AuditExport
}

func (e auditExportResponse) VisitExportAuditLogsResponse(w http.ResponseWriter) error {
	defer e.export.Close()
	next, stop := iter.Pull2(e.export.Entries())
	defer stop()
	// The first result is read before the status line is committed: a store
	// that opens its snapshot and then fails on the first row can still be
	// answered with the error envelope. After that a failure can only end
	// the connection.
	entry, err, more := next()
	if err != nil {
		return err
	}
	header := w.Header()
	header.Set("Content-Type", "text/csv; charset=utf-8")
	header.Set("Content-Disposition", `attachment; filename="audit-log.csv"`)
	header.Set("X-Truncated", strconv.FormatBool(e.export.Truncated()))
	w.WriteHeader(http.StatusOK)
	body := newIdleDeadlineWriter(w)
	out := csv.NewWriter(body)
	fail := func() error {
		// The status line is gone; ending the response early is the only
		// way to tell the client the file is incomplete.
		panic(http.ErrAbortHandler)
	}
	flush := func() error {
		out.Flush()
		return cmp.Or(out.Error(), body.finish())
	}
	if out.Write(auditCSVHeader) != nil {
		return fail()
	}
	for first := true; more; first = false {
		if out.Write(auditCSVRow(entry)) != nil {
			return fail()
		}
		// The first row goes out at once, so a client of a slow or short
		// export sees the file begin instead of waiting on a buffer to fill.
		if first && flush() != nil {
			return fail()
		}
		if entry, err, more = next(); err != nil {
			return fail()
		}
	}
	if flush() != nil {
		return fail()
	}
	return nil
}

func auditCSVRow(entry control.AuditLog) []string {
	details := ""
	if len(entry.Details) > 0 {
		// A map of what json.Unmarshal produced marshals.
		encoded, _ := json.Marshal(entry.Details)
		details = string(encoded)
	}
	return []string{
		csvText(entry.ID), entry.CreatedAt.UTC().Format(time.RFC3339Nano), string(entry.Actor.Kind),
		csvText(entry.Actor.ID), csvText(entry.Actor.Name), csvText(entry.Actor.Email),
		csvText(entry.Action), csvText(entry.Resource), csvText(details),
	}
}

// csvText keeps a spreadsheet from running a stored value as a formula. A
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
