package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"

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
