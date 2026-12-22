package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/tenancy"
)

// livePolicies limits policies (p) to those that did not end with their
// application.
const livePolicies = `p.deleted_at IS NULL`

const policySummarySelect = `
	SELECT p.revision, p.id, p.name, p.description, COALESCE(p.application_id, ''), COALESCE(a.name, ''),
		COALESCE((SELECT max(v.version) FROM policy_versions v WHERE v.policy_id = p.id AND v.version > 0), 0),
		p.archived_at, p.created_at, p.updated_at
	FROM policies p
	LEFT JOIN applications a ON a.id = p.application_id
	WHERE ` + livePolicies

func scanPolicySummary(row interface{ Scan(...any) error }) (control.PolicySummary, error) {
	var summary control.PolicySummary
	var archivedAt sql.NullTime
	err := row.Scan(&summary.Revision, &summary.ID, &summary.Name, &summary.Description, &summary.ApplicationID, &summary.ApplicationName,
		&summary.LatestVersion, &archivedAt, &summary.CreatedAt, &summary.UpdatedAt)
	if archivedAt.Valid {
		summary.ArchivedAt = &archivedAt.Time
	}
	return summary, err
}

// assignmentUseCounts counts, by policy, the current assignments that use it
// as target or baseline, once each. scope is a clause on pa.application_id
// that limits them to what a caller sees, or empty.
func assignmentUseCounts(scope string) string {
	use := func(column string) string {
		return `SELECT pa.id, ` + column + ` AS policy_id FROM policy_assignments pa LEFT JOIN applications a ON a.id = pa.application_id
			WHERE pa.superseded_at IS NULL AND (pa.application_id IS NULL OR a.deleted_at IS NULL)
			AND ` + column + ` IS NOT NULL` + scope
	}
	return `SELECT policy_id, count(*) AS n FROM (` + use("pa.policy_id") + ` UNION ` + use("pa.baseline_policy_id") + `) uses GROUP BY policy_id`
}

func (s *Store) ListPolicies(ctx context.Context, query control.PolicyQuery) ([]control.PolicySummary, error) {
	args := sqlArgs{query.Archived}
	visible, assignments := "", ""
	if scope := tenancy.FromContext(ctx); !scope.IsAll() {
		ids := args.add(scope.IDs())
		visible = ` AND (p.application_id IS NULL OR p.application_id = ANY(` + ids + `::text[]))`
		assignments = ` AND (pa.application_id IS NULL OR pa.application_id = ANY(` + ids + `::text[]))`
	}
	rows, err := s.one().QueryContext(ctx, `
		SELECT p.revision, p.id, p.name, p.description, COALESCE(p.application_id, ''), COALESCE(a.name, ''),
			COALESCE((SELECT max(v.version) FROM policy_versions v WHERE v.policy_id = p.id AND v.version > 0), 0),
			p.archived_at, p.created_at, p.updated_at, COALESCE(c.n, 0)
		FROM policies p
		LEFT JOIN applications a ON a.id = p.application_id
		LEFT JOIN (`+assignmentUseCounts(assignments)+`) c ON c.policy_id = p.id
		WHERE `+livePolicies+` AND (p.archived_at IS NOT NULL) = $1`+visible+`
		ORDER BY lower(p.name), p.id`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	summaries := []control.PolicySummary{}
	for rows.Next() {
		var summary control.PolicySummary
		var archivedAt sql.NullTime
		if err := rows.Scan(&summary.Revision, &summary.ID, &summary.Name, &summary.Description, &summary.ApplicationID, &summary.ApplicationName,
			&summary.LatestVersion, &archivedAt, &summary.CreatedAt, &summary.UpdatedAt, &summary.AssignmentCount); err != nil {
			return nil, err
		}
		if archivedAt.Valid {
			summary.ArchivedAt = &archivedAt.Time
		}
		summaries = append(summaries, summary)
	}
	return summaries, rows.Err()
}

func (s *Store) GetPolicy(ctx context.Context, policyID string) (control.Policy, error) {
	return within(ctx, s, read, func(ctx context.Context, tx *sql.Tx) (control.Policy, error) {
		return s.policyDetail(ctx, tx, policyID)
	})
}

func (s *Store) policyDetail(ctx context.Context, q reader, policyID string) (control.Policy, error) {
	summary, err := scanPolicySummary(q.QueryRowContext(ctx, policySummarySelect+` AND p.id = $1`, policyID))
	if errors.Is(err, sql.ErrNoRows) {
		return control.Policy{}, control.ErrNotFound
	}
	if err != nil {
		return control.Policy{}, err
	}
	detail := control.Policy{PolicySummary: summary, Versions: []control.PolicyVersionSummary{}}
	rows, err := q.QueryContext(ctx, versionSummarySelect+` WHERE v.policy_id = $1 AND v.version > 0 ORDER BY v.version DESC`, policyID)
	if err != nil {
		return control.Policy{}, err
	}
	defer rows.Close()
	for rows.Next() {
		version, err := scanPolicyVersion(rows, false)
		if err != nil {
			return control.Policy{}, err
		}
		detail.Versions = append(detail.Versions, version.PolicyVersionSummary)
	}
	if err := rows.Err(); err != nil {
		return control.Policy{}, err
	}
	if detail.Assignments, err = s.policyAssignments(ctx, q, policyID); err != nil {
		return control.Policy{}, err
	}
	detail.AssignmentCount = len(detail.Assignments)
	return detail, nil
}

// changesWithin confirms the caller may change what the application owns. An
// installation-wide policy or assignment (no application) reaches every
// application, so only a caller of every application changes it.
func changesWithin(ctx context.Context, appID string) error {
	scope := tenancy.FromContext(ctx)
	if (appID == "" && !scope.IsAll()) || (appID != "" && !scope.Allows(appID)) {
		return control.ErrForbidden
	}
	return nil
}

func (s *Store) CreatePolicy(ctx context.Context, draft control.PolicyDraft) (control.Policy, error) {
	draft, err := control.NormalizePolicyDraft(draft)
	if err != nil {
		return control.Policy{}, err
	}
	return within(ctx, s, console, func(ctx context.Context, tx *sql.Tx) (control.Policy, error) {
		if err := changesWithin(ctx, draft.ApplicationID); err != nil {
			return control.Policy{}, err
		}
		if draft.ApplicationID != "" {
			live, err := rowExists(ctx, tx, `SELECT 1 FROM applications WHERE id = $1 AND deleted_at IS NULL`, draft.ApplicationID)
			if err != nil {
				return control.Policy{}, err
			}
			if !live {
				return control.Policy{}, control.InvalidField("/application_id", control.FieldNotFound, "does not name an application")
			}
		}
		policyID, now := control.NewID("pol"), s.now().UTC()
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO policies (id, name, description, application_id, created_at, updated_at)
			VALUES ($1, $2, $3, NULLIF($4, ''), $5, $5)
		`, policyID, draft.Name, draft.Description, draft.ApplicationID, now); err != nil {
			return control.Policy{}, mapConstraintError(err)
		}
		if _, _, err := s.allocateVersion(ctx, tx, policyID, draft.Rules, draft.Note, 0); err != nil {
			return control.Policy{}, err
		}
		if err := s.audit(ctx, tx, control.AuditPolicyCreate, policyID, map[string]any{"name": draft.Name, "application_id": draft.ApplicationID}); err != nil {
			return control.Policy{}, err
		}
		return s.policyDetail(ctx, tx, policyID)
	})
}

// policyAssignments are the current assignments that use the policy as target
// or baseline, in the order the console lists them.
func (s *Store) policyAssignments(ctx context.Context, q reader, policyID string) ([]control.PolicyAssignment, error) {
	rows, err := s.queryAssignments(ctx, q, ` AND pa.superseded_at IS NULL AND (pa.policy_id = $1 OR pa.baseline_policy_id = $1)`, policyID)
	control.SortAssignments(rows)
	return rows, err
}

// UpdatePolicy changes a policy prepared against its current revision.
// Archiving also advances the assignment revision: an archived policy can no
// longer be assigned, which changes what an assignment change prepared
// against the revision before would do.
func (s *Store) UpdatePolicy(ctx context.Context, policyID string, patch control.PolicyPatch) (control.Policy, error) {
	patch, err := control.NormalizePolicyPatch(patch)
	if err != nil {
		return control.Policy{}, err
	}
	return within(ctx, s, console, func(ctx context.Context, tx *sql.Tx) (control.Policy, error) {
		current, err := s.policyDetail(ctx, tx, policyID)
		if err != nil {
			return control.Policy{}, err
		}
		if err := changesWithin(ctx, current.ApplicationID); err != nil {
			return control.Policy{}, err
		}
		if err := revise("policy", current.VisibleTo(tenancy.FromContext(ctx)), current.Revision, patch.ExpectedRevision); err != nil {
			return control.Policy{}, err
		}
		if patch.Archived != nil && *patch.Archived {
			if len(current.Assignments) > 0 {
				return control.Policy{}, control.ErrPolicyInUse
			}
			if current.ArchivedAt == nil {
				if _, err := advanceAssignmentRevision(ctx, tx); err != nil {
					return control.Policy{}, err
				}
			}
		}
		now := s.now().UTC()
		summary := current.PolicySummary
		details := control.ApplyPolicyPatch(&summary, patch, now)
		if _, err := tx.ExecContext(ctx, `
			UPDATE policies SET name = $2, description = $3, archived_at = $4, updated_at = $5, revision = revision + 1 WHERE id = $1
		`, policyID, summary.Name, summary.Description, summary.ArchivedAt, now); err != nil {
			return control.Policy{}, mapConstraintError(err)
		}
		if err := s.audit(ctx, tx, control.AuditPolicyUpdate, policyID, details); err != nil {
			return control.Policy{}, err
		}
		return s.policyDetail(ctx, tx, policyID)
	})
}

// CreatePolicyVersion makes a version of the policy holding rules, drafted
// when basedOnLatest was the policy's latest version, or answers the version
// that already holds them.
func (s *Store) CreatePolicyVersion(ctx context.Context, policyID string, rules []control.Rule, note string, basedOnLatest int) (control.PolicyVersion, bool, error) {
	note, err := control.NormalizeVersionNote(note)
	if err != nil {
		return control.PolicyVersion{}, false, err
	}
	return s.newVersion(ctx, policyID, rules, note, basedOnLatest)
}

// RestorePolicyDefaults makes a version of the default rules, all with the
// action.
func (s *Store) RestorePolicyDefaults(ctx context.Context, policyID string, action string, basedOnLatest int) (control.PolicyVersion, bool, error) {
	return s.newVersion(ctx, policyID, control.DefaultPolicyRules(action), control.RestoredDefaultsNote(action), basedOnLatest)
}

func (s *Store) newVersion(ctx context.Context, policyID string, rules []control.Rule, note string, basedOnLatest int) (control.PolicyVersion, bool, error) {
	type allocation struct {
		version control.PolicyVersion
		created bool
	}
	made, err := within(ctx, s, console, func(ctx context.Context, tx *sql.Tx) (allocation, error) {
		version, created, err := s.allocateVersion(ctx, tx, policyID, rules, note, basedOnLatest)
		return allocation{version, created}, err
	})
	return made.version, made.created, err
}

// allocateVersion returns the version of the policy that holds rules, made
// when none does. Every new version, a new policy's first included, comes
// from here: it is refused unless it was drafted on the policy's latest
// version (0 for a policy that has none), and a version that already holds
// the rules is answered instead of copied, even one older than the latest.
func (s *Store) allocateVersion(ctx context.Context, tx *sql.Tx, policyID string, rules []control.Rule, note string, basedOnLatest int) (control.PolicyVersion, bool, error) {
	current, err := scanPolicySummary(tx.QueryRowContext(ctx, policySummarySelect+` AND p.id = $1`, policyID))
	if errors.Is(err, sql.ErrNoRows) {
		return control.PolicyVersion{}, false, control.ErrNotFound
	}
	if err != nil {
		return control.PolicyVersion{}, false, err
	}
	if err := changesWithin(ctx, current.ApplicationID); err != nil {
		return control.PolicyVersion{}, false, err
	}
	if current.ArchivedAt != nil {
		return control.PolicyVersion{}, false, control.ErrPolicyArchived
	}
	if current.LatestVersion != basedOnLatest {
		policy, err := s.policyDetail(ctx, tx, policyID)
		if err != nil {
			return control.PolicyVersion{}, false, err
		}
		return control.PolicyVersion{}, false, control.StaleLatestVersion(policy.VisibleTo(tenancy.FromContext(ctx)))
	}
	stored, digest, err := control.PrepareVersionRules(policyID, rules)
	if err != nil {
		return control.PolicyVersion{}, false, err
	}
	if err := s.digestEarlierVersions(ctx, tx, policyID); err != nil {
		return control.PolicyVersion{}, false, err
	}
	var number int
	err = tx.QueryRowContext(ctx, `
		SELECT version FROM policy_versions WHERE policy_id = $1 AND version > 0 AND rules_digest = $2 ORDER BY version DESC LIMIT 1
	`, policyID, digest).Scan(&number)
	if err == nil {
		version, err := s.policyVersion(ctx, tx, policyID, number)
		return version, false, err
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return control.PolicyVersion{}, false, err
	}
	encoded, err := json.Marshal(stored)
	if err != nil {
		return control.PolicyVersion{}, false, err
	}
	if number, err = control.NextPolicyVersion(current.LatestVersion); err != nil {
		return control.PolicyVersion{}, false, err
	}
	now, author := s.now().UTC(), callerActor(ctx)
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO policy_versions (policy_id, version, rules, rule_count, note, rules_digest, created_by, created_by_email, created_by_name, created_at)
		VALUES ($1::text, $2::int, $3::jsonb, jsonb_array_length($3::jsonb), $4::text, $5::text,
			NULLIF($6::text, ''), NULLIF($7::text, ''), NULLIF($8::text, ''), $9::timestamptz)
	`, policyID, number, string(encoded), note, digest, author.ID, author.Email, author.Name, now); err != nil {
		return control.PolicyVersion{}, false, mapConstraintError(err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE policies SET updated_at = $2 WHERE id = $1`, policyID, now); err != nil {
		return control.PolicyVersion{}, false, err
	}
	if err := s.audit(ctx, tx, control.AuditPolicyVersionCreate, policyID, map[string]any{"name": current.Name, "version": number, "rule_count": len(stored)}); err != nil {
		return control.PolicyVersion{}, false, err
	}
	version, err := s.policyVersion(ctx, tx, policyID, number)
	return version, true, err
}

// digestBatch is how many earlier versions digestEarlierVersions holds in
// memory at once.
const digestBatch = 32

// digestEarlierVersions digests the versions of the policy stored before
// versions had digests, so their rules are found like any other's. Only the
// policy's first new version finds any; it digests them a batch at a time, as
// rules documents run to half a megabyte.
func (s *Store) digestEarlierVersions(ctx context.Context, tx *sql.Tx, policyID string) error {
	for {
		rows, err := tx.QueryContext(ctx, `SELECT version, rules::text FROM policy_versions WHERE policy_id = $1 AND version > 0 AND rules_digest IS NULL ORDER BY version LIMIT $2`, policyID, digestBatch)
		if err != nil {
			return err
		}
		var numbers []int
		var digests []string
		for rows.Next() {
			var number int
			var encoded string
			var rules []control.Rule
			if err := rows.Scan(&number, &encoded); err != nil {
				rows.Close()
				return err
			}
			if err := json.Unmarshal([]byte(encoded), &rules); err != nil {
				rows.Close()
				return err
			}
			numbers, digests = append(numbers, number), append(digests, control.DigestRules(policyID, rules))
		}
		rows.Close()
		if err := rows.Err(); err != nil || len(numbers) == 0 {
			return err
		}
		if _, err := tx.ExecContext(ctx, `
			UPDATE policy_versions v SET rules_digest = d.digest
			FROM unnest($2::int[], $3::text[]) AS d(version, digest)
			WHERE v.policy_id = $1 AND v.version = d.version
		`, policyID, numbers, digests); err != nil {
			return err
		}
	}
}

func (s *Store) GetPolicyVersion(ctx context.Context, policyID string, number int) (control.PolicyVersion, error) {
	if number < 1 || number > control.MaxPolicyVersion {
		return control.PolicyVersion{}, control.ErrNotFound
	}
	version, err := scanPolicyVersion(s.one().QueryRowContext(ctx, versionSelect+`
		JOIN policies p ON p.id = v.policy_id
		WHERE v.policy_id = $1 AND v.version = $2 AND `+livePolicies, policyID, number), true)
	if errors.Is(err, sql.ErrNoRows) {
		return control.PolicyVersion{}, control.ErrNotFound
	}
	return version, err
}

const versionColumns = `v.policy_id, v.version, v.rule_count, v.note,
	COALESCE(v.created_by, ''), COALESCE(v.created_by_email, ''), COALESCE(v.created_by_name, ''), v.created_at`

const versionFrom = `
	FROM policy_versions v`

// versionSummarySelect reads versions without their rules; versionSelect
// reads them whole.
const versionSummarySelect = `SELECT ` + versionColumns + versionFrom

const versionSelect = `SELECT ` + versionColumns + `, v.rules::text` + versionFrom

func (s *Store) policyVersion(ctx context.Context, q reader, policyID string, number int) (control.PolicyVersion, error) {
	version, err := scanPolicyVersion(q.QueryRowContext(ctx, versionSelect+` WHERE v.policy_id = $1 AND v.version = $2`, policyID, number), true)
	if errors.Is(err, sql.ErrNoRows) {
		return control.PolicyVersion{}, control.ErrNotFound
	}
	return version, err
}

func scanPolicyVersion(row interface{ Scan(...any) error }, withRules bool) (control.PolicyVersion, error) {
	var version control.PolicyVersion
	var authorID, authorEmail, authorName, encoded string
	targets := []any{&version.PolicyID, &version.Version, &version.RuleCount, &version.Note, &authorID, &authorEmail, &authorName, &version.CreatedAt}
	if withRules {
		targets = append(targets, &encoded)
	}
	if err := row.Scan(targets...); err != nil {
		return control.PolicyVersion{}, err
	}
	author := storedActor(authorID, authorEmail, authorName)
	version.CreatedBy = &author
	if withRules {
		if err := json.Unmarshal([]byte(encoded), &version.Rules); err != nil {
			return control.PolicyVersion{}, err
		}
	}
	return version, nil
}

// assignmentRevision is the one revision of every policy assignment: each
// change is decided against the state the previous one left and advances it.
func assignmentRevision(ctx context.Context, q reader) (int64, error) {
	var revision int64
	err := q.QueryRowContext(ctx, `SELECT assignment_revision FROM installation_state`).Scan(&revision)
	return revision, err
}

// advanceAssignmentRevision advances the assignment revision and returns it.
func advanceAssignmentRevision(ctx context.Context, tx *sql.Tx) (int64, error) {
	var revision int64
	err := tx.QueryRowContext(ctx, `UPDATE installation_state SET assignment_revision = assignment_revision + 1 RETURNING assignment_revision`).Scan(&revision)
	return revision, err
}

// assignmentSelect reads assignment rows (pa) with the names they show,
// leaving out rows of scopes whose application was deleted.
const assignmentSelect = `
	SELECT pa.id, pa.revision, pa.scope_kind, COALESCE(pa.application_id, ''), COALESCE(pa.environment_id, ''),
		COALESCE(a.name, ''), COALESCE(e.name, ''),
		COALESCE(pa.policy_id, ''), COALESCE(pa.policy_version, 0), COALESCE(tp.name, ''), COALESCE(tv.rule_count, 0), COALESCE(pa.canary_percent, 0),
		COALESCE(pa.baseline_policy_id, ''), COALESCE(pa.baseline_policy_version, 0), COALESCE(bp.name, ''), COALESCE(bv.rule_count, 0),
		COALESCE(pa.restored_from, ''), COALESCE(pa.created_by, ''), COALESCE(pa.created_by_email, ''), COALESCE(pa.created_by_name, ''),
		pa.created_at, pa.superseded_at
	FROM policy_assignments pa
	LEFT JOIN applications a ON a.id = pa.application_id
	LEFT JOIN environments e ON e.id = pa.environment_id
	LEFT JOIN policies tp ON tp.id = pa.policy_id
	LEFT JOIN policies bp ON bp.id = pa.baseline_policy_id
	LEFT JOIN policy_versions tv ON tv.policy_id = pa.policy_id AND tv.version = pa.policy_version
	LEFT JOIN policy_versions bv ON bv.policy_id = pa.baseline_policy_id AND bv.version = pa.baseline_policy_version
	WHERE (pa.application_id IS NULL OR a.deleted_at IS NULL)`

func scanAssignment(row interface{ Scan(...any) error }) (control.PolicyAssignment, error) {
	var assignment control.PolicyAssignment
	var kind, targetID, targetName, baselineID, baselineName, authorID, authorEmail, authorName string
	var targetVersion, baselineVersion, targetRules, baselineRules int
	var supersededAt sql.NullTime
	err := row.Scan(&assignment.ID, &assignment.Revision, &kind, &assignment.Scope.ApplicationID, &assignment.Scope.EnvironmentID,
		&assignment.Scope.ApplicationName, &assignment.Scope.EnvironmentName,
		&targetID, &targetVersion, &targetName, &targetRules, &assignment.CanaryPercent,
		&baselineID, &baselineVersion, &baselineName, &baselineRules,
		&assignment.RestoredFrom, &authorID, &authorEmail, &authorName, &assignment.CreatedAt, &supersededAt)
	if err != nil {
		return control.PolicyAssignment{}, err
	}
	assignment.Scope.Kind = control.ScopeKind(kind)
	if targetID != "" {
		assignment.Target = &control.PolicyRef{PolicyID: targetID, PolicyName: targetName, Version: targetVersion, RuleCount: targetRules}
	}
	if baselineID != "" {
		assignment.Baseline = &control.PolicyRef{PolicyID: baselineID, PolicyName: baselineName, Version: baselineVersion, RuleCount: baselineRules}
	}
	assignment.CreatedBy = storedActor(authorID, authorEmail, authorName)
	if supersededAt.Valid {
		assignment.SupersededAt = &supersededAt.Time
	}
	return assignment, nil
}

// queryAssignments reads the assignment rows that clause, appended to
// assignmentSelect's condition, selects.
func (s *Store) queryAssignments(ctx context.Context, q reader, clause string, args ...any) ([]control.PolicyAssignment, error) {
	rows, err := q.QueryContext(ctx, assignmentSelect+clause, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var assignments []control.PolicyAssignment
	for rows.Next() {
		assignment, err := scanAssignment(rows)
		if err != nil {
			return nil, err
		}
		assignments = append(assignments, assignment)
	}
	return assignments, rows.Err()
}

// scopeChain reads the current rows of the scope and the scopes enclosing it,
// which is all a change at scope is decided against besides innerCanary.
func (s *Store) scopeChain(ctx context.Context, q reader, scope control.PolicyScope) (control.Assignments, error) {
	rows, err := s.queryAssignments(ctx, q, ` AND pa.superseded_at IS NULL AND pa.scope_key = ANY($1::text[])`, scope.ChainKeys())
	return control.NewAssignments(rows), err
}

// insideScope is the condition on an assignment row (pa) that its scope lies
// strictly inside scope, with the arguments it takes.
func insideScope(scope control.PolicyScope, args *sqlArgs) string {
	switch scope.Kind {
	case control.ScopeInstallation:
		return `pa.scope_kind <> 'installation'`
	case control.ScopeApplication:
		return `pa.scope_kind = 'environment' AND pa.application_id = ` + args.add(scope.ApplicationID)
	}
	return `false`
}

// innerCanary asks, without reading any of them, whether a scope inside scope
// runs a canary.
func (s *Store) innerCanary(ctx context.Context, q reader, scope control.PolicyScope) (bool, error) {
	var args sqlArgs
	inside := insideScope(scope, &args)
	return rowExists(ctx, q, `
		SELECT 1 FROM policy_assignments pa LEFT JOIN applications a ON a.id = pa.application_id
		WHERE pa.superseded_at IS NULL AND (pa.application_id IS NULL OR a.deleted_at IS NULL)
			AND pa.policy_id IS NOT NULL AND pa.canary_percent < 100 AND `+inside+` LIMIT 1`, args...)
}

// insideAssignments reads the current rows with a target of the scopes inside
// scope, for a preview to name: the overrides a change would not reach.
func (s *Store) insideAssignments(ctx context.Context, q reader, scope control.PolicyScope) (control.Assignments, error) {
	var args sqlArgs
	inside := insideScope(scope, &args)
	rows, err := s.queryAssignments(ctx, q, ` AND pa.superseded_at IS NULL AND pa.policy_id IS NOT NULL AND `+inside, args...)
	return control.NewAssignments(rows), err
}

// chainAssignments reads, in one statement, the current rows of the scopes
// that decide what an agent of the application and environment runs.
func (s *Store) chainAssignments(ctx context.Context, q reader, appID string, envID string) (control.Assignments, error) {
	rows, err := s.queryAssignments(ctx, q, ` AND pa.superseded_at IS NULL AND pa.scope_key IN ('installation', 'application:' || $1, 'environment:' || $2)`, appID, envID)
	return control.NewAssignments(rows), err
}

func (s *Store) ListPolicyAssignments(ctx context.Context, query control.AssignmentQuery) (control.AssignmentList, error) {
	return within(ctx, s, read, func(ctx context.Context, tx *sql.Tx) (control.AssignmentList, error) {
		revision, err := assignmentRevision(ctx, tx)
		if err != nil {
			return control.AssignmentList{}, err
		}
		rows, err := s.currentAssignments(ctx, tx, query)
		if err != nil {
			return control.AssignmentList{}, err
		}
		control.SortAssignments(rows)
		return control.AssignmentList{Revision: revision, Items: append([]control.PolicyAssignment{}, rows...)}, nil
	})
}

// currentAssignments reads the installation's current assignment and those of
// the caller's applications that the query selects.
func (s *Store) currentAssignments(ctx context.Context, q reader, query control.AssignmentQuery) ([]control.PolicyAssignment, error) {
	clause, args := ` AND pa.superseded_at IS NULL`, sqlArgs{}
	if scope := tenancy.FromContext(ctx); !scope.IsAll() {
		clause += ` AND (pa.scope_kind = 'installation' OR pa.application_id = ANY(` + args.add(scope.IDs()) + `::text[]))`
	}
	if query.ApplicationID != "" {
		clause += ` AND (pa.scope_kind = 'installation' OR pa.application_id = ` + args.add(query.ApplicationID) + `)`
	}
	return s.queryAssignments(ctx, q, clause, args...)
}

// PolicyCoverage groups the agents of each environment by the version the
// agent views say they are due to run. Like a list of agents it fails when
// any of them has an inconsistent assignment.
func (s *Store) PolicyCoverage(ctx context.Context, query control.AssignmentQuery) ([]control.PolicyCoverage, error) {
	return within(ctx, s, read, func(ctx context.Context, tx *sql.Tx) ([]control.PolicyCoverage, error) {
		assigned, err := s.currentAssignments(ctx, tx, query)
		if err != nil {
			return nil, err
		}
		current := control.NewAssignments(assigned)
		fleet, err := s.agentFleet(ctx, tx)
		if err != nil {
			return nil, err
		}
		var args sqlArgs
		scope := tenancy.FromContext(ctx)
		statement, _ := s.agentViewsSQL(agentFilter{AgentQuery: control.AgentQuery{ApplicationID: query.ApplicationID}, scope: scope}, fleet, &args)
		where, args := scope.PostgreSQL("e.application_id", []string{"a.deleted_at IS NULL"}, args)
		if query.ApplicationID != "" {
			args = append(args, query.ApplicationID)
			where = append(where, fmt.Sprintf("e.application_id = $%d", len(args)))
		}
		rows, err := tx.QueryContext(ctx, statement+`
			SELECT e.application_id, e.id, COALESCE(c.effective_policy_id, ''), COALESCE(c.effective_policy_name, ''), COALESCE(c.effective_version, 0),
				count(c.id) AS agents, count(c.id) FILTER (WHERE c.runtime_state::jsonb->>'mode' = 'monitor'), COALESCE(bool_or(c.inconsistent), false)
			FROM environments e
			JOIN applications a ON a.id = e.application_id
			LEFT JOIN classified c ON c.environment_id = e.id AND c.application_id = e.application_id
			WHERE `+strings.Join(where, " AND ")+`
			GROUP BY a.name, e.application_id, e.name, e.id, 3, 4, 5
			ORDER BY a.name, e.application_id, e.name COLLATE "C", e.id, agents DESC, 3, 5`, args...)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		coverage := []control.PolicyCoverage{}
		for rows.Next() {
			var appID, envID string
			var ref control.PolicyRef
			var agents, reportingOnly int
			var inconsistent bool
			if err := rows.Scan(&appID, &envID, &ref.PolicyID, &ref.PolicyName, &ref.Version, &agents, &reportingOnly, &inconsistent); err != nil {
				return nil, err
			}
			if inconsistent {
				return nil, control.ErrInconsistentAssignment
			}
			if last := len(coverage) - 1; last < 0 || coverage[last].EnvironmentID != envID {
				coverage = append(coverage, control.PolicyCoverage{ApplicationID: appID, EnvironmentID: envID, Assignment: current.InForce(appID, envID), Running: []control.PolicyShare{}})
			}
			if agents == 0 {
				continue
			}
			share := control.PolicyShare{Agents: agents}
			if ref.PolicyID != "" {
				share.Policy = &ref
			}
			item := &coverage[len(coverage)-1]
			item.Running = append(item.Running, share)
			item.Agents += agents
			item.ReportingOnly += reportingOnly
		}
		return coverage, rows.Err()
	})
}

func (s *Store) ListPolicyAssignmentHistory(ctx context.Context, query control.AssignmentHistoryQuery) (control.AssignmentPage, error) {
	return within(ctx, s, read, func(ctx context.Context, tx *sql.Tx) (control.AssignmentPage, error) {
		if _, err := s.scopeView(ctx, tx, query.Scope); errors.Is(err, control.ErrInvalid) {
			return control.AssignmentPage{}, control.ErrNotFound
		} else if err != nil {
			return control.AssignmentPage{}, err
		}
		rows, err := s.queryAssignments(ctx, tx, ` AND pa.scope_key = $1 AND ($2::bigint = 0 OR pa.revision < $2::bigint) ORDER BY pa.revision DESC LIMIT $3`,
			query.Scope.Key(), query.Before, query.Limit+1)
		if err != nil {
			return control.AssignmentPage{}, err
		}
		return control.PageHistory(append([]control.PolicyAssignment{}, rows...), query), nil
	})
}

func (s *Store) PreviewPolicyAssignment(ctx context.Context, draft control.AssignmentDraft) (control.AssignmentPreview, error) {
	if err := draft.Validate(); err != nil {
		return control.AssignmentPreview{}, err
	}
	return within(ctx, s, read, func(ctx context.Context, tx *sql.Tx) (control.AssignmentPreview, error) {
		revision, err := assignmentRevision(ctx, tx)
		if err != nil {
			return control.AssignmentPreview{}, err
		}
		facts, err := s.assignmentFacts(ctx, tx, draft, revision)
		if err != nil {
			return control.AssignmentPreview{}, err
		}
		if facts.Inside, err = s.insideAssignments(ctx, tx, draft.Scope); err != nil {
			return control.AssignmentPreview{}, err
		}
		row, err := control.PlanAssignment(draft, facts)
		if err != nil {
			return control.AssignmentPreview{}, err
		}
		// The agents the change reaches are those inside the scope without a
		// current assignment of their own nearer than it. One of them runs one
		// side of the deciding assignment before, and of the one after, by the
		// bucket function agents resolve with.
		nearer := map[control.ScopeKind]string{
			control.ScopeInstallation: `'application:' || g.application_id, 'environment:' || g.environment_id`,
			control.ScopeApplication:  `'environment:' || g.environment_id`,
		}[draft.Scope.Kind]
		overridden := "false"
		if nearer != "" {
			overridden = `EXISTS (SELECT 1 FROM policy_assignments pa WHERE pa.superseded_at IS NULL
				AND pa.policy_id IS NOT NULL AND pa.scope_key IN (` + nearer + `))`
		}
		before, after := facts.Deciders(row)
		rows, err := tx.QueryContext(ctx, `
			SELECT min(b.bucket), count(*)
			FROM agents g JOIN applications a ON a.id = g.application_id
			CROSS JOIN LATERAL (SELECT ohmyrasp_canary_bucket(g.id) AS bucket) b
			WHERE a.deleted_at IS NULL AND g.ignored_at IS NULL
				AND ($1::text = '' OR g.application_id = $1::text) AND ($2::text = '' OR g.environment_id = $2::text)
				AND NOT `+overridden+`
			GROUP BY b.bucket < $3::int, b.bucket < $4::int
			ORDER BY 1`,
			draft.Scope.ApplicationID, draft.Scope.EnvironmentID, before.CanaryShare(), after.CanaryShare())
		if err != nil {
			return control.AssignmentPreview{}, err
		}
		defer rows.Close()
		var groups []control.AgentGroup
		for rows.Next() {
			var group control.AgentGroup
			if err := rows.Scan(&group.LowestBucket, &group.Agents); err != nil {
				return control.AssignmentPreview{}, err
			}
			groups = append(groups, group)
		}
		if err := rows.Err(); err != nil {
			return control.AssignmentPreview{}, err
		}
		return control.PreviewAssignment(row, facts, groups), nil
	})
}

// ChangePolicyAssignment makes one assignment change, decided against the
// state the previous change left, prepared against the assignment revision
// it advances.
func (s *Store) ChangePolicyAssignment(ctx context.Context, draft control.AssignmentDraft, expectedRevision int64) (control.PolicyAssignment, error) {
	if err := draft.Validate(); err != nil {
		return control.PolicyAssignment{}, err
	}
	return within(ctx, s, console, func(ctx context.Context, tx *sql.Tx) (control.PolicyAssignment, error) {
		if err := changesWithin(ctx, draft.Scope.ApplicationID); err != nil {
			return control.PolicyAssignment{}, err
		}
		revision, err := assignmentRevision(ctx, tx)
		if err != nil {
			return control.PolicyAssignment{}, err
		}
		facts, err := s.assignmentFacts(ctx, tx, draft, revision)
		if err != nil {
			return control.PolicyAssignment{}, err
		}
		row, err := control.DecideAssignment(draft, facts, expectedRevision)
		if err != nil {
			return control.PolicyAssignment{}, err
		}
		now := s.now().UTC()
		row.ID = control.NewID("pas")
		if row.Revision, err = advanceAssignmentRevision(ctx, tx); err != nil {
			return control.PolicyAssignment{}, err
		}
		if _, err := tx.ExecContext(ctx, `
			UPDATE policy_assignments SET superseded_at = $2 WHERE scope_key = $1 AND superseded_at IS NULL
		`, draft.Scope.Key(), now); err != nil {
			return control.PolicyAssignment{}, err
		}
		target, baseline := row.Target, row.Baseline
		if target == nil {
			target = &control.PolicyRef{}
		}
		if baseline == nil {
			baseline = &control.PolicyRef{}
		}
		author := callerActor(ctx)
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO policy_assignments (id, revision, scope_kind, scope_key, application_id, environment_id,
				policy_id, policy_version, canary_percent, baseline_policy_id, baseline_policy_version, restored_from,
				created_by, created_by_email, created_by_name, created_at)
			VALUES ($1, $2, $3, $4, NULLIF($5, ''), NULLIF($6, ''), NULLIF($7, ''), NULLIF($8, 0), NULLIF($9, 0),
				NULLIF($10, ''), NULLIF($11, 0), NULLIF($12, ''), NULLIF($13, ''), NULLIF($14, ''), NULLIF($15, ''), $16)
		`, row.ID, row.Revision, string(draft.Scope.Kind), draft.Scope.Key(), draft.Scope.ApplicationID, draft.Scope.EnvironmentID,
			target.PolicyID, target.Version, row.CanaryPercent, baseline.PolicyID, baseline.Version, row.RestoredFrom,
			author.ID, author.Email, author.Name, now); err != nil {
			return control.PolicyAssignment{}, mapConstraintError(err)
		}
		if err := s.audit(ctx, tx, control.AuditPolicyAssignmentChange, row.ID, control.AssignmentAuditDetails(draft, facts, row)); err != nil {
			return control.PolicyAssignment{}, err
		}
		written, err := s.queryAssignments(ctx, tx, ` AND pa.id = $1`, row.ID)
		if err != nil {
			return control.PolicyAssignment{}, err
		}
		if len(written) != 1 {
			return control.PolicyAssignment{}, fmt.Errorf("policy assignment %s is not readable after it was written", row.ID)
		}
		return written[0], nil
	})
}

func (s *Store) assignmentFacts(ctx context.Context, q reader, draft control.AssignmentDraft, revision int64) (control.AssignmentFacts, error) {
	scope, err := s.scopeView(ctx, q, draft.Scope)
	if err != nil {
		return control.AssignmentFacts{}, err
	}
	current, err := s.scopeChain(ctx, q, draft.Scope)
	if err != nil {
		return control.AssignmentFacts{}, err
	}
	facts := control.AssignmentFacts{Revision: revision, Scope: scope, Current: current}
	if facts.InnerCanary, err = s.innerCanary(ctx, q, draft.Scope); err != nil {
		return control.AssignmentFacts{}, err
	}
	if draft.Action == control.RestoreAssignment {
		sources, err := s.queryAssignments(ctx, q, ` AND pa.id = $1`, draft.RestoredID())
		if err != nil {
			return control.AssignmentFacts{}, err
		}
		if len(sources) == 1 {
			facts.Source = &sources[0]
		}
	}
	policyID, number := draft.TargetOf(facts.Source)
	if policyID == "" {
		return facts, nil
	}
	facts.Target.PolicyRef = control.PolicyRef{PolicyID: policyID, Version: number}
	err = q.QueryRowContext(ctx, `
		SELECT p.name, COALESCE(p.application_id, ''), p.archived_at IS NOT NULL, v.version IS NOT NULL, COALESCE(v.rule_count, 0)
		FROM policies p
		LEFT JOIN policy_versions v ON v.policy_id = p.id AND v.version = $2
		WHERE p.id = $1 AND `+livePolicies,
		policyID, number).Scan(&facts.Target.PolicyName, &facts.Target.ApplicationID, &facts.Target.Archived, &facts.Target.VersionFound, &facts.Target.RuleCount)
	switch {
	case errors.Is(err, sql.ErrNoRows):
	case err != nil:
		return control.AssignmentFacts{}, err
	default:
		facts.Target.PolicyFound = true
	}
	return facts, nil
}

// scopeView names a scope, or reports which of its ids names nothing.
func (s *Store) scopeView(ctx context.Context, q reader, scope control.PolicyScope) (control.ScopeView, error) {
	view := control.ScopeView{PolicyScope: scope}
	if scope.Kind == control.ScopeInstallation {
		return view, nil
	}
	err := q.QueryRowContext(ctx, `SELECT name FROM applications WHERE id = $1 AND deleted_at IS NULL`, scope.ApplicationID).Scan(&view.ApplicationName)
	if errors.Is(err, sql.ErrNoRows) {
		return view, control.ScopeNotFound(scope, false, false)
	}
	if err != nil || scope.Kind != control.ScopeEnvironment {
		return view, err
	}
	err = q.QueryRowContext(ctx, `SELECT name FROM environments WHERE id = $1 AND application_id = $2`, scope.EnvironmentID, scope.ApplicationID).Scan(&view.EnvironmentName)
	if errors.Is(err, sql.ErrNoRows) {
		return view, control.ScopeNotFound(scope, true, false)
	}
	return view, err
}
