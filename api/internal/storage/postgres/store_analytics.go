package postgres

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/tenancy"
)

// argList numbers query parameters as they are added.
type argList []any

func (a *argList) add(value any) string {
	*a = append(*a, value)
	return fmt.Sprintf("$%d", len(*a))
}

// where is the WHERE clause of an overview query: the caller's scope, the
// application and environment it names, and any further conditions.
func (a *argList) where(ctx context.Context, query control.OverviewQuery, conditions ...string) string {
	clauses, args := tenancy.FromContext(ctx).PostgreSQL("application_id", nil, *a)
	*a = args
	if query.ApplicationID != "" {
		clauses = append(clauses, "application_id = "+a.add(query.ApplicationID))
	}
	if query.EnvironmentID != "" {
		clauses = append(clauses, "environment_id = "+a.add(query.EnvironmentID))
	}
	clauses = append(clauses, "purged_at IS NULL")
	return " WHERE " + strings.Join(append(clauses, conditions...), " AND ")
}

// joinSpellings joins a subquery named a, whose name column holds a lowered
// spelling, to the class of that spelling (m.class, null when unlisted). The
// spelling table lives in control; here it only travels as two arrays.
func (a *argList) joinSpellings(spellings []control.Spelling) string {
	names := make([]string, len(spellings))
	classes := make([]string, len(spellings))
	for i, spelling := range spellings {
		names[i], classes[i] = spelling.Name, spelling.Class
	}
	return fmt.Sprintf("LEFT JOIN unnest(%s::text[], %s::text[]) AS m(name, class) ON m.name = a.name", a.add(names), a.add(classes))
}

// asciiLowerTrimSQL is control's asciiLowerTrim as an expression: it strips
// bytes up to the space from both ends and lowers A-Z only, so SQL and Go
// classify the same strings alike whatever the database locale.
func asciiLowerTrimSQL(expr string) string {
	return `translate(regexp_replace(` + expr + `, '^[\x01-\x20]+|[\x01-\x20]+$', '', 'g'), 'ABCDEFGHIJKLMNOPQRSTUVWXYZ', 'abcdefghijklmnopqrstuvwxyz')`
}

// Overview counts events in the outbox, the system of record, so a new event
// shows at once and the numbers do not depend on analytics storage. The recycle
// bin is counted: analytics hide only purged events.
//
// Every figure is read in one snapshot, so the totals, the trend and the
// rankings describe the same events however much is ingested meanwhile. The
// action, hook and algorithm of each event are folded into their classes in
// SQL, so no query returns more rows than there are classes, buckets or ranks,
// whatever spellings the stored events carry; severity is stored folded.
func (s *Store) Overview(ctx context.Context, query control.OverviewQuery) (control.Overview, error) {
	return s.overview(ctx, query, nil)
}

// overview is Overview with a hook run after each query, given the query's name
// (trend, severity, hooks, algorithms or errors) and the number of rows it
// returned, so a test can commit an event between two queries and see that no
// query returns more rows than its class, bucket or rank count.
func (s *Store) overview(ctx context.Context, query control.OverviewQuery, afterQuery func(name string, rows int)) (control.Overview, error) {
	return within(ctx, s, read, func(ctx context.Context, tx *sql.Tx) (control.Overview, error) {
		window := query.Window
		tally := control.NewOverviewTally(window)
		run := func(name, statement string, args argList, scan func(*sql.Rows) error) error {
			rows, err := tx.QueryContext(ctx, statement, args...)
			if err != nil {
				return err
			}
			returned := 0
			for rows.Next() {
				returned++
				if err := scan(rows); err != nil {
					rows.Close()
					return err
				}
			}
			if err := closeRows(rows); err != nil {
				return err
			}
			if afterQuery != nil {
				afterQuery(name, returned)
			}
			return nil
		}
		// Attacks of the window and of the one before, per bucket and action class.
		var args argList
		step := args.add(int64(window.Bucket.Width() / time.Second))
		where := args.where(ctx, query, "type = 'attack'", "occurred_at >= "+args.add(window.Previous().From), "occurred_at < "+args.add(window.To))
		err := run("trend", fmt.Sprintf(`
			SELECT to_timestamp((floor(extract(epoch FROM occurred_at) / %[1]s::bigint) * %[1]s::bigint)::double precision), %[2]s, COUNT(*)
			FROM event_ingest_outbox e%[3]s
			GROUP BY 1, 2`, step, eventActionSQL, where), args, func(rows *sql.Rows) error {
			var bucket time.Time
			var class string
			var count int
			if err := rows.Scan(&bucket, &class, &count); err != nil {
				return err
			}
			tally.AddAttack(bucket.UTC(), class, count)
			return nil
		})
		if err != nil {
			return control.Overview{}, err
		}

		// The rest describe the attacks of the window itself.
		inWindow := func(args *argList) string {
			return args.where(ctx, query, "type = 'attack'", "occurred_at >= "+args.add(window.From), "occurred_at < "+args.add(window.To))
		}
		scanNamed := func(add func(string, int)) func(*sql.Rows) error {
			return func(rows *sql.Rows) error {
				var name string
				var count int
				if err := rows.Scan(&name, &count); err != nil {
					return err
				}
				add(name, count)
				return nil
			}
		}

		args = nil
		err = run("severity", `SELECT severity, COUNT(*) FROM event_ingest_outbox`+inWindow(&args)+` GROUP BY 1`, args, scanNamed(tally.AddSeverity))
		if err != nil {
			return control.Overview{}, err
		}

		// Rankings group first and cut afterwards; ties break by bytes, as in Go.
		args = nil
		err = run("hooks", fmt.Sprintf(`
			SELECT name, count FROM (
				SELECT name, COUNT(*) AS count
				FROM (SELECT %s AS name FROM event_ingest_outbox%s) a
				WHERE name <> ''
				GROUP BY name
			) ranked
			ORDER BY count DESC, name COLLATE "C" ASC LIMIT %d`, asciiLowerTrimSQL("hook"), inWindow(&args), control.OverviewTopCount), args, scanNamed(tally.AddHook))
		if err != nil {
			return control.Overview{}, err
		}
		args = nil
		join := args.joinSpellings(control.AlgorithmSpellings())
		err = run("algorithms", fmt.Sprintf(`
			SELECT name, count FROM (
				SELECT COALESCE(m.class, a.name) AS name, COUNT(*) AS count
				FROM (SELECT %s AS name FROM event_ingest_outbox%s) a %s
				WHERE a.name <> ''
				GROUP BY 1
			) ranked
			ORDER BY count DESC, name COLLATE "C" ASC LIMIT %d`, asciiLowerTrimSQL("algorithm"), inWindow(&args), join, control.OverviewTopCount), args, scanNamed(tally.AddAlgorithm))
		if err != nil {
			return control.Overview{}, err
		}

		args = nil
		where = args.where(ctx, query, "type = 'error'", "occurred_at >= "+args.add(window.From), "occurred_at < "+args.add(window.To))
		err = run("errors", `SELECT COUNT(*) FROM event_ingest_outbox`+where, args, func(rows *sql.Rows) error {
			var count int
			if err := rows.Scan(&count); err != nil {
				return err
			}
			tally.AddErrors(count)
			return nil
		})
		if err != nil {
			return control.Overview{}, err
		}
		return tally.Overview(), nil
	})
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
// purged, by type and by severity, in one snapshot.
func (s *Store) EventTotals(ctx context.Context) (control.EventTotals, error) {
	scope := tenancy.FromContext(ctx)
	appFilters, appArgs := scope.PostgreSQL("id", []string{"deleted_at IS NULL"}, nil)
	filters, args := scope.PostgreSQL("application_id", []string{"purged_at IS NULL"}, nil)
	where := " WHERE " + strings.Join(filters, " AND ")
	return within(ctx, s, read, func(ctx context.Context, tx *sql.Tx) (control.EventTotals, error) {
		totals := control.EventTotals{ByType: map[string]int{}, BySeverity: map[string]int{}}
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM applications WHERE `+strings.Join(appFilters, " AND "), appArgs...).Scan(&totals.ApplicationCount); err != nil {
			return control.EventTotals{}, err
		}
		if err := scanCounts(ctx, tx, `SELECT type, COUNT(*) FROM event_ingest_outbox`+where+` GROUP BY type`, totals.ByType, args...); err != nil {
			return control.EventTotals{}, err
		}
		if err := scanCounts(ctx, tx, `SELECT severity, COUNT(*) FROM event_ingest_outbox`+where+` GROUP BY severity`, totals.BySeverity, args...); err != nil {
			return control.EventTotals{}, err
		}
		return totals, nil
	})
}

// Observability reads runtime cost from analytics storage. Without it, or when
// a read fails, the affected datasets say they are unavailable rather than
// empty. Policy names are an extra: only a cancelled request fails the report
// because of them.
func (s *Store) Observability(ctx context.Context, query control.ObservabilityQuery) (control.ObservabilityReport, error) {
	if s.analytics == nil {
		return control.NewObservabilityReport(), nil
	}
	report, err := s.analytics.Observability(ctx, query)
	if err != nil {
		return control.ObservabilityReport{}, err
	}
	if err := s.namePolicies(ctx, report.RuleOverhead.Items); err != nil {
		slog.WarnContext(ctx, "analytics: policy names unavailable", "error", err)
		if ctx.Err() != nil {
			return control.ObservabilityReport{}, ctx.Err()
		}
	}
	return report, nil
}

// namePolicies sets the name of every policy that rule overhead is attributed
// to, but only where the caller may see the policy: an agent supplies the id
// with its telemetry, so an id of another application's policy must stay
// anonymous. An id that text cannot hold (a NUL byte, invalid UTF-8) names no
// policy and is left out of the lookup, which would otherwise fail on it.
func (s *Store) namePolicies(ctx context.Context, items []control.RuleOverhead) error {
	var ids []string
	for _, item := range items {
		if item.PolicyID != "" && utf8.ValidString(item.PolicyID) && !strings.ContainsRune(item.PolicyID, 0) {
			ids = append(ids, item.PolicyID)
		}
	}
	if len(ids) == 0 {
		return nil
	}
	statement := `SELECT id, name FROM policies WHERE id = ANY($1::text[])`
	args := []any{ids}
	if scope := tenancy.FromContext(ctx); !scope.IsAll() {
		statement += ` AND (application_id IS NULL OR application_id = ANY($2::text[]))`
		args = append(args, scope.IDs())
	}
	rows, err := s.one().QueryContext(ctx, statement, args...)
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

// RecordRuleOverhead writes per-rule timing rollups to analytics, their only
// home; without analytics storage it does nothing. The door admits it like
// every other write of an agent, so one that arrives during an upgrade or
// after its secret was rotated writes nothing. The write follows outside the
// transaction: the installation lock must never wait for ClickHouse, or an
// analytics outage would stop every console change.
func (s *Store) RecordRuleOverhead(ctx context.Context, samples []control.RuleOverheadSample) error {
	if len(samples) == 0 || s.analytics == nil {
		return nil
	}
	recorder, ok := s.analytics.(RuleOverheadAnalytics)
	if !ok {
		return nil
	}
	if err := s.transact(ctx, agent, func(context.Context, *sql.Tx) error { return nil }); err != nil {
		return err
	}
	return recorder.RecordRuleOverheads(ctx, samples)
}
