package postgres

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/tenancy"
)

// rawGroupLimit bounds the distinct raw hook and algorithm spellings read
// before they merge into canonical names, so a flood of invented names cannot
// make the overview unbounded.
const rawGroupLimit = 500

// Overview counts events in the outbox, the system of record, so a new event
// shows at once and the numbers do not depend on analytics storage. The recycle
// bin is counted: analytics hide only purged events.
func (s *Store) Overview(ctx context.Context, query control.OverviewQuery) (control.Overview, error) {
	window := query.Window
	tally := control.NewOverviewTally(window)
	filters, args := query.Scope.PostgreSQL("application_id", nil, nil)
	if query.ApplicationID != "" {
		args = append(args, query.ApplicationID)
		filters = append(filters, fmt.Sprintf("application_id = $%d", len(args)))
	}
	if query.EnvironmentID != "" {
		args = append(args, query.EnvironmentID)
		filters = append(filters, fmt.Sprintf("environment_id = $%d", len(args)))
	}
	scoped := func(extra ...string) string {
		return " WHERE " + strings.Join(append(append([]string{}, filters...), extra...), " AND ")
	}
	argsFrom := func(bounds ...any) []any { return append(append([]any{}, args...), bounds...) }
	next := len(args)
	from := fmt.Sprintf("occurred_at >= $%d AND occurred_at < $%d", next+1, next+2)

	// Attacks of the window and of the one before, per bucket and action.
	step := int64(window.Bucket.Width() / time.Second)
	rows, err := s.db.QueryContext(ctx, fmt.Sprintf(`
		SELECT to_timestamp((floor(extract(epoch FROM occurred_at) / $%d::bigint) * $%d::bigint)::double precision),
			lower(btrim(COALESCE(attributes->>'action', ''))), COUNT(*)
		FROM event_ingest_outbox`, next+3, next+3)+scoped("type = 'attack'", from)+`
		GROUP BY 1, 2`, argsFrom(window.Previous().From, window.To, step)...)
	if err != nil {
		return control.Overview{}, err
	}
	for rows.Next() {
		var bucket time.Time
		var action string
		var count int
		if err := rows.Scan(&bucket, &action, &count); err != nil {
			rows.Close()
			return control.Overview{}, err
		}
		tally.AddAttack(bucket.UTC(), action, count)
	}
	if err := closeRows(rows); err != nil {
		return control.Overview{}, err
	}

	inWindow := argsFrom(window.From, window.To)
	rankings := []struct {
		column string
		add    func(string, int)
	}{
		{"lower(btrim(severity))", tally.AddSeverity},
		{"hook", tally.AddHook},
		{"algorithm", tally.AddAlgorithm},
	}
	for _, ranking := range rankings {
		rows, err := s.db.QueryContext(ctx, fmt.Sprintf(`
			SELECT %s AS name, COUNT(*)
			FROM event_ingest_outbox`, ranking.column)+scoped("type = 'attack'", from)+fmt.Sprintf(`
			GROUP BY name ORDER BY COUNT(*) DESC, name ASC LIMIT %d`, rawGroupLimit), inWindow...)
		if err != nil {
			return control.Overview{}, err
		}
		for rows.Next() {
			var name string
			var count int
			if err := rows.Scan(&name, &count); err != nil {
				rows.Close()
				return control.Overview{}, err
			}
			ranking.add(name, count)
		}
		if err := closeRows(rows); err != nil {
			return control.Overview{}, err
		}
	}

	var errorCount int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM event_ingest_outbox`+scoped("type = 'error'", from), inWindow...).Scan(&errorCount); err != nil {
		return control.Overview{}, err
	}
	tally.AddErrors(errorCount)
	return tally.Overview(), nil
}

func closeRows(rows interface {
	Close() error
	Err() error
}) error {
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	return rows.Close()
}

// EventTotals counts the caller's applications and every event that is not
// purged, by type and by severity.
func (s *Store) EventTotals(ctx context.Context, scope tenancy.Scope) (control.EventTotals, error) {
	totals := control.EventTotals{ByType: map[string]int{}, BySeverity: map[string]int{}}
	appFilters, appArgs := scope.PostgreSQL("id", []string{"organization_id = $1", "deleted_at IS NULL"}, []any{s.organizationID})
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM applications WHERE `+strings.Join(appFilters, " AND "), appArgs...).Scan(&totals.ApplicationCount); err != nil {
		return control.EventTotals{}, err
	}
	filters, args := scope.PostgreSQL("application_id", nil, nil)
	where := ""
	if len(filters) > 0 {
		where = " WHERE " + strings.Join(filters, " AND ")
	}
	if err := scanCounts(ctx, s.db, `SELECT type, COUNT(*) FROM event_ingest_outbox`+where+` GROUP BY type`, totals.ByType, args...); err != nil {
		return control.EventTotals{}, err
	}
	if err := scanCounts(ctx, s.db, `SELECT severity, COUNT(*) FROM event_ingest_outbox`+where+` GROUP BY severity`, totals.BySeverity, args...); err != nil {
		return control.EventTotals{}, err
	}
	return totals, nil
}

// Observability reads runtime cost from analytics storage. Without it, or when
// a read fails, the affected datasets say they are unavailable rather than
// empty.
func (s *Store) Observability(ctx context.Context, query control.ObservabilityQuery) (control.ObservabilityReport, error) {
	if s.analytics == nil {
		return control.NewObservabilityReport(), nil
	}
	report, err := s.analytics.Observability(ctx, query)
	if err != nil {
		return control.ObservabilityReport{}, err
	}
	if err := s.namePolicies(ctx, report.RuleOverhead.Items); err != nil {
		return control.ObservabilityReport{}, err
	}
	return report, nil
}

// namePolicies sets the name of every policy that rule overhead is attributed to.
func (s *Store) namePolicies(ctx context.Context, items []control.RuleOverhead) error {
	var ids []string
	for _, item := range items {
		if item.PolicyID != "" {
			ids = append(ids, item.PolicyID)
		}
	}
	if len(ids) == 0 {
		return nil
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id, name FROM policies WHERE organization_id = $1 AND id = ANY($2::text[])`, s.organizationID, ids)
	if err != nil {
		return err
	}
	defer rows.Close()
	names := map[string]string{}
	for rows.Next() {
		var id, name string
		if err := rows.Scan(&id, &name); err != nil {
			return err
		}
		names[id] = name
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for i := range items {
		items[i].PolicyName = names[items[i].PolicyID]
	}
	return nil
}

// RecordRuleOverhead writes per-rule timing rollups directly to ClickHouse
// analytics, bypassing Postgres event_ingest_outbox and audit_logs. When
// ClickHouse analytics is disabled, it is a clean no-op.
func (s *Store) RecordRuleOverhead(ctx context.Context, samples []control.RuleOverheadSample) error {
	if len(samples) == 0 || s.analytics == nil {
		return nil
	}
	recorder, ok := s.analytics.(RuleOverheadAnalytics)
	if !ok {
		return nil
	}
	return recorder.RecordRuleOverheads(ctx, samples)
}
