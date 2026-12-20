package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/ohmyrasp/control-plane/internal/control"
)

// readSnapshot is a read-only transaction whose statements all see one
// snapshot, so a list and the revision it reports agree.
var readSnapshot = &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true}

// livePolicies limits policies (p) to those whose application (a, joined on
// p.application_id) was not deleted.
const livePolicies = `(p.application_id IS NULL OR a.deleted_at IS NULL)`

const policySummarySelect = `
	SELECT p.id, p.name, p.description, COALESCE(p.application_id, ''), COALESCE(a.name, ''),
		COALESCE((SELECT max(v.version) FROM policy_versions v WHERE v.policy_id = p.id AND v.version > 0), 0),
		p.archived_at, p.created_at, p.updated_at
	FROM policies p
	LEFT JOIN applications a ON a.id = p.application_id
	WHERE p.organization_id = $1 AND ` + livePolicies

func scanPolicySummary(row interface{ Scan(...any) error }) (control.PolicySummary, error) {
	var summary control.PolicySummary
	var archivedAt sql.NullTime
	err := row.Scan(&summary.ID, &summary.Name, &summary.Description, &summary.ApplicationID, &summary.ApplicationName,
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
			WHERE pa.organization_id = $1 AND pa.superseded_at IS NULL AND (pa.application_id IS NULL OR a.deleted_at IS NULL)
			AND ` + column + ` IS NOT NULL` + scope
	}
	return `SELECT policy_id, count(*) AS n FROM (` + use("pa.policy_id") + ` UNION ` + use("pa.baseline_policy_id") + `) uses GROUP BY policy_id`
}

func (s *Store) ListPolicies(ctx context.Context, query control.PolicyQuery) ([]control.PolicySummary, error) {
	tx, err := s.db.BeginTx(ctx, readSnapshot)
	if err != nil {
		return nil, err
	}
	defer rollback(tx)
	args := sqlArgs{s.organizationID, query.Archived}
	visible, assignments := "", ""
	if query.Scope != nil {
		scope := args.add([]string(query.Scope))
		visible = ` AND (p.application_id IS NULL OR p.application_id = ANY(` + scope + `::text[]))`
		assignments = ` AND (pa.application_id IS NULL OR pa.application_id = ANY(` + scope + `::text[]))`
	}
	rows, err := tx.QueryContext(ctx, `
		SELECT p.id, p.name, p.description, COALESCE(p.application_id, ''), COALESCE(a.name, ''),
			COALESCE((SELECT max(v.version) FROM policy_versions v WHERE v.policy_id = p.id AND v.version > 0), 0),
			p.archived_at, p.created_at, p.updated_at, COALESCE(c.n, 0)
		FROM policies p
		LEFT JOIN applications a ON a.id = p.application_id
		LEFT JOIN (`+assignmentUseCounts(assignments)+`) c ON c.policy_id = p.id
		WHERE p.organization_id = $1 AND `+livePolicies+` AND (p.archived_at IS NOT NULL) = $2`+visible+`
		ORDER BY lower(p.name), p.id`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	summaries := []control.PolicySummary{}
	for rows.Next() {
		var summary control.PolicySummary
		var archivedAt sql.NullTime
		if err := rows.Scan(&summary.ID, &summary.Name, &summary.Description, &summary.ApplicationID, &summary.ApplicationName,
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
	tx, err := s.db.BeginTx(ctx, readSnapshot)
	if err != nil {
		return control.Policy{}, err
	}
	defer rollback(tx)
	return s.policyDetail(ctx, tx, policyID)
}

func (s *Store) policyDetail(ctx context.Context, q queryer, policyID string) (control.Policy, error) {
	summary, err := scanPolicySummary(q.QueryRowContext(ctx, policySummarySelect+` AND p.id = $2`, s.organizationID, policyID))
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

func (s *Store) CreatePolicy(ctx context.Context, actorID string, draft control.PolicyDraft) (control.Policy, error) {
	draft, err := control.NormalizePolicyDraft(draft)
	if err != nil {
		return control.Policy{}, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return control.Policy{}, err
	}
	defer rollback(tx)
	if err := s.requireApplication(ctx, tx, draft.ApplicationID); errors.Is(err, control.ErrNotFound) {
		return control.Policy{}, control.InvalidField("/application_id", control.FieldNotFound, "does not name an application")
	} else if err != nil {
		return control.Policy{}, err
	}
	policyID, now := control.NewID("pol"), s.now().UTC()
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO policies (id, organization_id, name, description, application_id, created_at, updated_at)
		VALUES ($1, $2, $3, $4, NULLIF($5, ''), $6, $6)
	`, policyID, s.organizationID, draft.Name, draft.Description, draft.ApplicationID, now); err != nil {
		return control.Policy{}, mapConstraintError(err)
	}
	if _, _, err := s.allocateVersion(ctx, tx, actorID, policyID, draft.Rules, draft.Note); err != nil {
		return control.Policy{}, err
	}
	if err := s.audit(ctx, tx, actorID, "policy.create", policyID, map[string]any{"name": draft.Name, "application_id": draft.ApplicationID}); err != nil {
		return control.Policy{}, err
	}
	policy, err := s.policyDetail(ctx, tx, policyID)
	if err != nil {
		return control.Policy{}, err
	}
	return policy, tx.Commit()
}

// policyAssignments are the current assignments that use the policy as target
// or baseline, in the order the console lists them.
func (s *Store) policyAssignments(ctx context.Context, q queryer, policyID string) ([]control.PolicyAssignment, error) {
	rows, err := s.queryAssignments(ctx, q, ` AND pa.superseded_at IS NULL AND (pa.policy_id = $2 OR pa.baseline_policy_id = $2)`, policyID)
	control.SortAssignments(rows)
	return rows, err
}

// requireApplication answers ErrNotFound for an application id that names
// no live application of the organization; an empty id needs none.
func (s *Store) requireApplication(ctx context.Context, q queryer, appID string) error {
	if appID != "" {
		exists, err := rowExists(ctx, q, `SELECT 1 FROM applications WHERE id = $1 AND organization_id = $2 AND deleted_at IS NULL`, appID, s.organizationID)
		if err != nil {
			return err
		}
		if !exists {
			return control.ErrNotFound
		}
	}
	return nil
}

// UpdatePolicy changes a policy. Archiving takes the organization lock that
// assignment changes take, so no change can assign the policy while it is
// archived.
func (s *Store) UpdatePolicy(ctx context.Context, actorID string, policyID string, patch control.PolicyPatch) (control.Policy, error) {
	patch, err := control.NormalizePolicyPatch(patch)
	if err != nil {
		return control.Policy{}, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return control.Policy{}, err
	}
	defer rollback(tx)
	archiving := patch.Archived != nil && *patch.Archived
	var revision int64
	if archiving {
		if revision, err = s.lockAssignments(ctx, tx); err != nil {
			return control.Policy{}, err
		}
	}
	summary, err := scanPolicySummary(tx.QueryRowContext(ctx, policySummarySelect+` AND p.id = $2 FOR UPDATE OF p`, s.organizationID, policyID))
	if errors.Is(err, sql.ErrNoRows) {
		return control.Policy{}, control.ErrNotFound
	}
	if err != nil {
		return control.Policy{}, err
	}
	if archiving {
		inUse, err := s.policyAssignments(ctx, tx, policyID)
		if err != nil {
			return control.Policy{}, err
		}
		if len(inUse) > 0 {
			return control.Policy{}, control.ErrPolicyInUse
		}
		// An archived policy can no longer be assigned, which changes what a
		// change prepared against the revision before would do.
		if summary.ArchivedAt == nil {
			if _, err := tx.ExecContext(ctx, `UPDATE organizations SET assignment_revision = $2 WHERE id = $1`, s.organizationID, revision+1); err != nil {
				return control.Policy{}, err
			}
		}
	}
	now := s.now().UTC()
	details := control.ApplyPolicyPatch(&summary, patch, now)
	if _, err := tx.ExecContext(ctx, `
		UPDATE policies SET name = $2, description = $3, archived_at = $4, updated_at = $5 WHERE id = $1
	`, policyID, summary.Name, summary.Description, summary.ArchivedAt, now); err != nil {
		return control.Policy{}, mapConstraintError(err)
	}
	if err := s.audit(ctx, tx, actorID, "policy.update", policyID, details); err != nil {
		return control.Policy{}, err
	}
	policy, err := s.policyDetail(ctx, tx, policyID)
	if err != nil {
		return control.Policy{}, err
	}
	return policy, tx.Commit()
}

func (s *Store) CreatePolicyVersion(ctx context.Context, actorID string, policyID string, rules []control.Rule, note string) (control.PolicyVersion, bool, error) {
	note, err := control.NormalizeVersionNote(note)
	if err != nil {
		return control.PolicyVersion{}, false, err
	}
	return s.inAllocation(ctx, func(tx *sql.Tx) (control.PolicyVersion, bool, error) {
		return s.allocateVersion(ctx, tx, actorID, policyID, rules, note)
	})
}

func (s *Store) RestorePolicyDefaults(ctx context.Context, actorID string, policyID string) (control.PolicyVersion, bool, error) {
	return s.inAllocation(ctx, func(tx *sql.Tx) (control.PolicyVersion, bool, error) {
		return s.allocateVersion(ctx, tx, actorID, policyID, control.DefaultPolicyRules(), control.RestoredDefaultsNote)
	})
}

func (s *Store) inAllocation(ctx context.Context, allocate func(tx *sql.Tx) (control.PolicyVersion, bool, error)) (control.PolicyVersion, bool, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return control.PolicyVersion{}, false, err
	}
	defer rollback(tx)
	version, created, err := allocate(tx)
	if err != nil {
		return control.PolicyVersion{}, false, err
	}
	return version, created, tx.Commit()
}

// allocateVersion returns the version of the policy that holds rules, made
// when none does. It holds the policy row's lock, so one allocation at a time
// serves version creation, policy creation and restoring defaults, and it
// returns exactly the version it made or found.
func (s *Store) allocateVersion(ctx context.Context, tx *sql.Tx, actorID string, policyID string, rules []control.Rule, note string) (control.PolicyVersion, bool, error) {
	var archived bool
	err := tx.QueryRowContext(ctx, `
		SELECT p.archived_at IS NOT NULL
		FROM policies p LEFT JOIN applications a ON a.id = p.application_id
		WHERE p.id = $1 AND p.organization_id = $2 AND `+livePolicies+`
		FOR UPDATE OF p
	`, policyID, s.organizationID).Scan(&archived)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return control.PolicyVersion{}, false, control.ErrNotFound
	case err != nil:
		return control.PolicyVersion{}, false, err
	case archived:
		return control.PolicyVersion{}, false, control.ErrPolicyArchived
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
	var highest int
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(max(version), 0) FROM policy_versions WHERE policy_id = $1`, policyID).Scan(&highest); err != nil {
		return control.PolicyVersion{}, false, err
	}
	if number, err = control.NextPolicyVersion(highest); err != nil {
		return control.PolicyVersion{}, false, err
	}
	now := s.now().UTC()
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO policy_versions (policy_id, version, rules, rule_count, note, rules_digest, created_by, created_by_email, created_at)
		VALUES ($1::text, $7::int, $2::jsonb, jsonb_array_length($2::jsonb), $3::text, $4::text, NULLIF($5::text, ''),
			(SELECT email::text FROM users WHERE id = $5::text), $6::timestamptz)
	`, policyID, string(encoded), note, digest, actorID, now, number); err != nil {
		return control.PolicyVersion{}, false, mapConstraintError(err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE policies SET updated_at = $2 WHERE id = $1`, policyID, now); err != nil {
		return control.PolicyVersion{}, false, err
	}
	if err := s.audit(ctx, tx, actorID, "policy.version.create", policyID, map[string]any{"version": number, "rule_count": len(stored)}); err != nil {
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
// policy's first new version finds any; it digests them under the policy
// row's lock a batch at a time, as rules documents run to half a megabyte.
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
	live, err := rowExists(ctx, s.db, `
		SELECT 1 FROM policies p LEFT JOIN applications a ON a.id = p.application_id
		WHERE p.id = $1 AND p.organization_id = $2 AND `+livePolicies, policyID, s.organizationID)
	if err != nil {
		return control.PolicyVersion{}, err
	}
	if !live {
		return control.PolicyVersion{}, control.ErrNotFound
	}
	return s.policyVersion(ctx, s.db, policyID, number)
}

const versionColumns = `v.policy_id, v.version, v.rule_count, v.note, COALESCE(v.created_by, ''), COALESCE(v.created_by_email, ''), v.created_at`

const versionFrom = `
	FROM policy_versions v`

// versionSummarySelect reads versions without their rules; versionSelect
// reads them whole.
const versionSummarySelect = `SELECT ` + versionColumns + versionFrom

const versionSelect = `SELECT ` + versionColumns + `, v.rules::text` + versionFrom

func (s *Store) policyVersion(ctx context.Context, q queryer, policyID string, number int) (control.PolicyVersion, error) {
	version, err := scanPolicyVersion(q.QueryRowContext(ctx, versionSelect+` WHERE v.policy_id = $1 AND v.version = $2`, policyID, number), true)
	if errors.Is(err, sql.ErrNoRows) {
		return control.PolicyVersion{}, control.ErrNotFound
	}
	return version, err
}

func scanPolicyVersion(row interface{ Scan(...any) error }, withRules bool) (control.PolicyVersion, error) {
	var version control.PolicyVersion
	var authorID, authorEmail, encoded string
	targets := []any{&version.PolicyID, &version.Version, &version.RuleCount, &version.Note, &authorID, &authorEmail, &version.CreatedAt}
	if withRules {
		targets = append(targets, &encoded)
	}
	if err := row.Scan(targets...); err != nil {
		return control.PolicyVersion{}, err
	}
	author := control.ActorFor(authorID, authorEmail)
	version.CreatedBy = &author
	if withRules {
		if err := json.Unmarshal([]byte(encoded), &version.Rules); err != nil {
			return control.PolicyVersion{}, err
		}
	}
	return version, nil
}

// lockAssignments takes the organization row lock every assignment change
// takes, and returns the revision it holds.
func (s *Store) lockAssignments(ctx context.Context, tx *sql.Tx) (int64, error) {
	var revision int64
	err := tx.QueryRowContext(ctx, `SELECT assignment_revision FROM organizations WHERE id = $1 FOR NO KEY UPDATE`, s.organizationID).Scan(&revision)
	return revision, err
}

// assignmentSelect reads assignment rows (pa) with the names they show,
// leaving out rows of scopes whose application was deleted.
const assignmentSelect = `
	SELECT pa.id, pa.revision, pa.scope_kind, COALESCE(pa.application_id, ''), COALESCE(pa.environment_id, ''),
		COALESCE(a.name, ''), COALESCE(e.name, ''),
		COALESCE(pa.policy_id, ''), COALESCE(pa.policy_version, 0), COALESCE(tp.name, ''), COALESCE(tv.rule_count, 0), COALESCE(pa.canary_percent, 0),
		COALESCE(pa.baseline_policy_id, ''), COALESCE(pa.baseline_policy_version, 0), COALESCE(bp.name, ''), COALESCE(bv.rule_count, 0),
		COALESCE(pa.restored_from, ''), COALESCE(pa.created_by, ''), COALESCE(pa.created_by_email, ''),
		pa.created_at, pa.superseded_at
	FROM policy_assignments pa
	LEFT JOIN applications a ON a.id = pa.application_id
	LEFT JOIN environments e ON e.id = pa.environment_id
	LEFT JOIN policies tp ON tp.id = pa.policy_id
	LEFT JOIN policies bp ON bp.id = pa.baseline_policy_id
	LEFT JOIN policy_versions tv ON tv.policy_id = pa.policy_id AND tv.version = pa.policy_version
	LEFT JOIN policy_versions bv ON bv.policy_id = pa.baseline_policy_id AND bv.version = pa.baseline_policy_version
	WHERE pa.organization_id = $1 AND (pa.application_id IS NULL OR a.deleted_at IS NULL)`

func scanAssignment(row interface{ Scan(...any) error }) (control.PolicyAssignment, error) {
	var assignment control.PolicyAssignment
	var kind, targetID, targetName, baselineID, baselineName, authorID, authorEmail string
	var targetVersion, baselineVersion, targetRules, baselineRules int
	var supersededAt sql.NullTime
	err := row.Scan(&assignment.ID, &assignment.Revision, &kind, &assignment.Scope.ApplicationID, &assignment.Scope.EnvironmentID,
		&assignment.Scope.ApplicationName, &assignment.Scope.EnvironmentName,
		&targetID, &targetVersion, &targetName, &targetRules, &assignment.CanaryPercent,
		&baselineID, &baselineVersion, &baselineName, &baselineRules,
		&assignment.RestoredFrom, &authorID, &authorEmail, &assignment.CreatedAt, &supersededAt)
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
	assignment.CreatedBy = control.ActorFor(authorID, authorEmail)
	if supersededAt.Valid {
		assignment.SupersededAt = &supersededAt.Time
	}
	return assignment, nil
}

func (s *Store) queryAssignments(ctx context.Context, q queryer, clause string, args ...any) ([]control.PolicyAssignment, error) {
	rows, err := q.QueryContext(ctx, assignmentSelect+clause, append([]any{s.organizationID}, args...)...)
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
func (s *Store) scopeChain(ctx context.Context, q queryer, scope control.PolicyScope) (control.Assignments, error) {
	rows, err := s.queryAssignments(ctx, q, ` AND pa.superseded_at IS NULL AND pa.scope_key = ANY($2::text[])`, scope.ChainKeys())
	return control.NewAssignments(rows), err
}

// insideScope is the condition on an assignment row (pa) that its scope lies
// strictly inside scope, with the arguments it takes.
func insideScope(scope control.PolicyScope, args *sqlArgs) string {
	switch scope.Kind {
	case control.ScopeOrganization:
		return `pa.scope_kind <> 'organization'`
	case control.ScopeApplication:
		return `pa.scope_kind = 'environment' AND pa.application_id = ` + args.add(scope.ApplicationID)
	}
	return `false`
}

// innerCanary asks, without reading any of them, whether a scope inside scope
// runs a canary.
func (s *Store) innerCanary(ctx context.Context, q queryer, scope control.PolicyScope) (bool, error) {
	args := sqlArgs{s.organizationID}
	inside := insideScope(scope, &args)
	return rowExists(ctx, q, `
		SELECT 1 FROM policy_assignments pa LEFT JOIN applications a ON a.id = pa.application_id
		WHERE pa.organization_id = $1 AND pa.superseded_at IS NULL AND (pa.application_id IS NULL OR a.deleted_at IS NULL)
			AND pa.policy_id IS NOT NULL AND pa.canary_percent < 100 AND `+inside+` LIMIT 1`, args...)
}

// insideAssignments reads the current rows with a target of the scopes inside
// scope, for a preview to name: the overrides a change would not reach.
func (s *Store) insideAssignments(ctx context.Context, q queryer, scope control.PolicyScope) (control.Assignments, error) {
	args := sqlArgs{s.organizationID}
	inside := insideScope(scope, &args)
	rows, err := s.queryAssignments(ctx, q, ` AND pa.superseded_at IS NULL AND pa.policy_id IS NOT NULL AND `+inside, args[1:]...)
	return control.NewAssignments(rows), err
}

// chainAssignments reads, in one statement, the current rows of the scopes
// that decide what an agent of the application and environment runs.
func (s *Store) chainAssignments(ctx context.Context, q queryer, appID string, envID string) (control.Assignments, error) {
	rows, err := s.queryAssignments(ctx, q, ` AND pa.superseded_at IS NULL AND pa.scope_key IN ('organization', 'application:' || $2, 'environment:' || $3)`, appID, envID)
	return control.NewAssignments(rows), err
}

func (s *Store) ListPolicyAssignments(ctx context.Context, query control.AssignmentQuery) (control.AssignmentList, error) {
	tx, err := s.db.BeginTx(ctx, readSnapshot)
	if err != nil {
		return control.AssignmentList{}, err
	}
	defer rollback(tx)
	list := control.AssignmentList{Items: []control.PolicyAssignment{}}
	if err := tx.QueryRowContext(ctx, `SELECT assignment_revision FROM organizations WHERE id = $1`, s.organizationID).Scan(&list.Revision); err != nil {
		return control.AssignmentList{}, err
	}
	clause, args := ` AND pa.superseded_at IS NULL`, sqlArgs{s.organizationID}
	if query.Scope != nil {
		clause += ` AND (pa.scope_kind = 'organization' OR pa.application_id = ANY(` + args.add([]string(query.Scope)) + `::text[]))`
	}
	if query.ApplicationID != "" {
		clause += ` AND (pa.scope_kind = 'organization' OR pa.application_id = ` + args.add(query.ApplicationID) + `)`
	}
	rows, err := s.queryAssignments(ctx, tx, clause, args[1:]...)
	if err != nil {
		return control.AssignmentList{}, err
	}
	control.SortAssignments(rows)
	list.Items = append(list.Items, rows...)
	return list, nil
}

func (s *Store) ListPolicyAssignmentHistory(ctx context.Context, query control.AssignmentHistoryQuery) (control.AssignmentPage, error) {
	tx, err := s.db.BeginTx(ctx, readSnapshot)
	if err != nil {
		return control.AssignmentPage{}, err
	}
	defer rollback(tx)
	if _, err := s.scopeView(ctx, tx, query.Scope); errors.Is(err, control.ErrInvalid) {
		return control.AssignmentPage{}, control.ErrNotFound
	} else if err != nil {
		return control.AssignmentPage{}, err
	}
	rows, err := s.queryAssignments(ctx, tx, ` AND pa.scope_key = $2 AND ($3::bigint = 0 OR pa.revision < $3::bigint) ORDER BY pa.revision DESC LIMIT $4`,
		query.Scope.Key(), query.Before, query.Limit+1)
	if err != nil {
		return control.AssignmentPage{}, err
	}
	return control.PageHistory(append([]control.PolicyAssignment{}, rows...), query), nil
}

func (s *Store) PreviewPolicyAssignment(ctx context.Context, draft control.AssignmentDraft) (control.AssignmentPreview, error) {
	if err := draft.Validate(); err != nil {
		return control.AssignmentPreview{}, err
	}
	tx, err := s.db.BeginTx(ctx, readSnapshot)
	if err != nil {
		return control.AssignmentPreview{}, err
	}
	defer rollback(tx)
	var revision int64
	if err := tx.QueryRowContext(ctx, `SELECT assignment_revision FROM organizations WHERE id = $1`, s.organizationID).Scan(&revision); err != nil {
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
	// The agents the change decides are counted in the database, as
	// AssignmentFacts.Decides selects them: inside the scope and without a
	// current assignment of their own nearer than it; the canary's members by
	// the bucket function agents resolve with.
	nearer := map[control.ScopeKind]string{
		control.ScopeOrganization: `'application:' || g.application_id, 'environment:' || g.environment_id`,
		control.ScopeApplication:  `'environment:' || g.environment_id`,
	}[draft.Scope.Kind]
	overridden := "false"
	if nearer != "" {
		overridden = `EXISTS (SELECT 1 FROM policy_assignments pa WHERE pa.organization_id = $1 AND pa.superseded_at IS NULL
			AND pa.policy_id IS NOT NULL AND pa.scope_key IN (` + nearer + `))`
	}
	var decided control.DecidedAgents
	if err := tx.QueryRowContext(ctx, `
		SELECT count(*), count(*) FILTER (WHERE $4::int > 0 AND ohmyrasp_canary_bucket(g.id) < $4::int)
		FROM agents g JOIN applications a ON a.id = g.application_id
		WHERE a.organization_id = $1 AND a.deleted_at IS NULL AND g.ignored_at IS NULL
			AND ($2::text = '' OR g.application_id = $2::text) AND ($3::text = '' OR g.environment_id = $3::text)
			AND NOT `+overridden,
		s.organizationID, draft.Scope.ApplicationID, draft.Scope.EnvironmentID, row.CanaryShare()).Scan(&decided.Agents, &decided.InCanary); err != nil {
		return control.AssignmentPreview{}, err
	}
	return control.PreviewAssignment(row, facts, decided), nil
}

// ChangePolicyAssignment makes one assignment change under the organization
// row lock: every change is decided against the state the previous one left
// and raises the one organization revision.
func (s *Store) ChangePolicyAssignment(ctx context.Context, actorID string, draft control.AssignmentDraft, expectedRevision int64) (control.PolicyAssignment, error) {
	if err := draft.Validate(); err != nil {
		return control.PolicyAssignment{}, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return control.PolicyAssignment{}, err
	}
	defer rollback(tx)
	revision, err := s.lockAssignments(ctx, tx)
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
	row.ID, row.Revision = control.NewID("pas"), revision+1
	if _, err := tx.ExecContext(ctx, `
		UPDATE policy_assignments SET superseded_at = $3 WHERE organization_id = $1 AND scope_key = $2 AND superseded_at IS NULL
	`, s.organizationID, draft.Scope.Key(), now); err != nil {
		return control.PolicyAssignment{}, err
	}
	target, baseline := row.Target, row.Baseline
	if target == nil {
		target = &control.PolicyRef{}
	}
	if baseline == nil {
		baseline = &control.PolicyRef{}
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO policy_assignments (id, organization_id, revision, scope_kind, scope_key, application_id, environment_id,
			policy_id, policy_version, canary_percent, baseline_policy_id, baseline_policy_version, restored_from, created_by, created_by_email, created_at)
		VALUES ($1, $2, $3, $4, $5, NULLIF($6, ''), NULLIF($7, ''), NULLIF($8, ''), NULLIF($9, 0), NULLIF($10, 0),
			NULLIF($11, ''), NULLIF($12, 0), NULLIF($13, ''), NULLIF($14, ''), (SELECT email::text FROM users WHERE id = $14), $15)
	`, row.ID, s.organizationID, row.Revision, string(draft.Scope.Kind), draft.Scope.Key(), draft.Scope.ApplicationID, draft.Scope.EnvironmentID,
		target.PolicyID, target.Version, row.CanaryPercent, baseline.PolicyID, baseline.Version, row.RestoredFrom, actorID, now); err != nil {
		return control.PolicyAssignment{}, mapConstraintError(err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE organizations SET assignment_revision = $2 WHERE id = $1`, s.organizationID, row.Revision); err != nil {
		return control.PolicyAssignment{}, err
	}
	if err := s.audit(ctx, tx, actorID, "policy.assignment.change", row.ID, control.AssignmentAuditDetails(draft, row)); err != nil {
		return control.PolicyAssignment{}, err
	}
	written, err := s.queryAssignments(ctx, tx, ` AND pa.id = $2`, row.ID)
	if err != nil {
		return control.PolicyAssignment{}, err
	}
	if len(written) != 1 {
		return control.PolicyAssignment{}, fmt.Errorf("policy assignment %s is not readable after it was written", row.ID)
	}
	return written[0], tx.Commit()
}

func (s *Store) assignmentFacts(ctx context.Context, q queryer, draft control.AssignmentDraft, revision int64) (control.AssignmentFacts, error) {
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
		sources, err := s.queryAssignments(ctx, q, ` AND pa.id = $2`, draft.RestoredID())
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
		LEFT JOIN applications a ON a.id = p.application_id
		LEFT JOIN policy_versions v ON v.policy_id = p.id AND v.version = $3
		WHERE p.id = $1 AND p.organization_id = $2 AND `+livePolicies,
		policyID, s.organizationID, number).Scan(&facts.Target.PolicyName, &facts.Target.ApplicationID, &facts.Target.Archived, &facts.Target.VersionFound, &facts.Target.RuleCount)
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
func (s *Store) scopeView(ctx context.Context, q queryer, scope control.PolicyScope) (control.ScopeView, error) {
	view := control.ScopeView{PolicyScope: scope}
	if scope.Kind == control.ScopeOrganization {
		return view, nil
	}
	err := q.QueryRowContext(ctx, `SELECT name FROM applications WHERE id = $1 AND organization_id = $2 AND deleted_at IS NULL`,
		scope.ApplicationID, s.organizationID).Scan(&view.ApplicationName)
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
