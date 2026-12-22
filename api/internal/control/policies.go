package control

import (
	"cmp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/ohmyrasp/control-plane/internal/tenancy"
)

// PolicySummary is a policy as the list shows it. AssignmentCount counts the
// current assignments the caller sees that use it as target or baseline.
type PolicySummary struct {
	// Revision advances with every console edit of the resource and with nothing
	// else; an edit names the revision it was prepared against.
	Revision        int64
	ID              string
	Name            string
	Description     string
	ApplicationID   string
	ApplicationName string
	LatestVersion   int
	AssignmentCount int
	ArchivedAt      *time.Time
	CreatedAt       time.Time
	UpdatedAt       time.Time
}

// PolicyVersionSummary is one immutable version without its rules.
type PolicyVersionSummary struct {
	Version   int
	RuleCount int
	Note      string
	CreatedBy *RecordedActor
	CreatedAt time.Time
}

// PolicyVersion is one immutable version with its rules.
type PolicyVersion struct {
	PolicyID string
	PolicyVersionSummary
	Rules []Rule
}

// Policy is a policy with its versions, newest first, and the current
// assignments that use it.
type Policy struct {
	PolicySummary
	Versions    []PolicyVersionSummary
	Assignments []PolicyAssignment
}

// VisibleTo narrows the policy's assignments to those a caller limited to
// scope sees, and counts them.
func (p Policy) VisibleTo(scope tenancy.Scope) Policy {
	visible := make([]PolicyAssignment, 0, len(p.Assignments))
	for _, row := range p.Assignments {
		if row.Scope.visibleTo(scope) {
			visible = append(visible, row)
		}
	}
	p.Assignments, p.AssignmentCount = visible, len(visible)
	return p
}

// PolicyDraft is a policy to create. Without rules its first version holds
// the default rules, all with Action (block when empty).
type PolicyDraft struct {
	Name          string
	Description   string
	ApplicationID string
	Action        string
	Rules         []Rule
	Note          string
}

// PolicyPatch changes the members that are set.
type PolicyPatch struct {
	// ExpectedRevision is the revision the edit was prepared against.
	ExpectedRevision int64
	Name             *string
	Description      *string
	Archived         *bool
}

type PolicyQuery struct {
	Archived bool
}

// Limits on what a policy and its versions are called and described with.
const (
	MaxPolicyNameLength        = 80
	MaxPolicyDescriptionLength = 500
	MaxVersionNoteLength       = 200
)

// RestoredDefaultsNote is the note of a version made by restoring the default
// rules with the action.
func RestoredDefaultsNote(action string) string {
	if action == "log" {
		return "Restored default rules, only logging"
	}
	return "Restored default rules"
}

// NormalizePolicyDraft checks a draft as submitted and trims what the contract
// lets it trim. Without rules the first version holds the default rules.
func NormalizePolicyDraft(draft PolicyDraft) (PolicyDraft, error) {
	fields := checkPolicyName(draft.Name, nil)
	fields = checkLength(fields, "/description", draft.Description, MaxPolicyDescriptionLength)
	fields = checkLength(fields, "/note", draft.Note, MaxVersionNoteLength)
	draft.Description, draft.Note = strings.TrimSpace(draft.Description), strings.TrimSpace(draft.Note)
	draft.ApplicationID = strings.TrimSpace(draft.ApplicationID)
	switch {
	case draft.Rules == nil:
		draft.Rules = DefaultPolicyRules(cmp.Or(draft.Action, "block"))
	case draft.Action != "":
		fields = append(fields, FieldError{Path: "/action", Code: FieldNotAllowed, Message: "is for the default rules; the rules given carry their own"})
	}
	if len(fields) > 0 {
		return PolicyDraft{}, ValidationError{Fields: fields}
	}
	return draft, nil
}

// NormalizePolicyPatch checks the members a patch sets as submitted and trims
// what the contract lets it trim.
func NormalizePolicyPatch(patch PolicyPatch) (PolicyPatch, error) {
	var fields []FieldError
	if patch.Name == nil && patch.Description == nil && patch.Archived == nil {
		fields = append(fields, FieldError{Path: "", Code: FieldRequired, Message: "must change at least one member"})
	}
	if patch.Name != nil {
		fields = checkPolicyName(*patch.Name, fields)
	}
	if patch.Description != nil {
		fields = checkLength(fields, "/description", *patch.Description, MaxPolicyDescriptionLength)
		patch.Description = new(strings.TrimSpace(*patch.Description))
	}
	if len(fields) > 0 {
		return PolicyPatch{}, ValidationError{Fields: fields}
	}
	return patch, nil
}

// NormalizeVersionNote checks a version note's length as submitted and trims it.
func NormalizeVersionNote(note string) (string, error) {
	if fields := checkLength(nil, "/note", note, MaxVersionNoteLength); len(fields) > 0 {
		return "", ValidationError{Fields: fields}
	}
	return strings.TrimSpace(note), nil
}

// checkPolicyName holds a name to the contract's PolicyName: one non-empty
// line without padding. A padded name is refused, never trimmed into another
// name.
func checkPolicyName(name string, fields []FieldError) []FieldError {
	first, _ := utf8.DecodeRuneInString(name)
	last, _ := utf8.DecodeLastRuneInString(name)
	switch {
	case name == "":
		return append(fields, FieldError{Path: "/name", Code: FieldRequired, Message: "is required"})
	case unicode.IsSpace(first) || unicode.IsSpace(last) || strings.ContainsAny(name, "\n\r\u2028\u2029"):
		return append(fields, FieldError{Path: "/name", Code: FieldInvalidFormat, Message: "must be one line without leading or trailing whitespace"})
	}
	return checkLength(fields, "/name", name, MaxPolicyNameLength)
}

// ApplyPolicyPatch sets the patched members on a policy and returns the
// audit details of the change, with the name the policy then has.
func ApplyPolicyPatch(policy *PolicySummary, patch PolicyPatch, now time.Time) map[string]any {
	if patch.Name != nil {
		policy.Name = *patch.Name
	}
	details := map[string]any{"name": policy.Name}
	if patch.Description != nil {
		policy.Description, details["description"] = *patch.Description, *patch.Description
	}
	switch {
	case patch.Archived == nil:
	case !*patch.Archived:
		policy.ArchivedAt, details["archived"] = nil, false
	case policy.ArchivedAt == nil:
		policy.ArchivedAt, details["archived"] = &now, true
	}
	return details
}

// PrepareVersionRules validates rules for a new version of the policy and
// returns them as stored, with ids minted, and their digest.
func PrepareVersionRules(policyID string, rules []Rule) ([]Rule, string, error) {
	stored, problems := checkRules(policyID, rules)
	if len(problems) > 0 {
		return nil, "", ValidationError{Fields: problems}
	}
	return stored, RulesDigest(stored), nil
}

// DigestRules is the digest a version of the policy holding rules is found
// by, for versions stored before digests were.
func DigestRules(policyID string, rules []Rule) string {
	return RulesDigest(MintRuleIDs(policyID, NormalizeRules(rules)))
}

// ErrPolicyArchived refuses a new version of an archived policy.
var ErrPolicyArchived = ConflictError{Resource: "policy", Message: "This policy is archived. Restore it before changing its rules."}

// MaxPolicyVersion is the highest version number a policy can have: versions
// are stored as a PostgreSQL integer.
const MaxPolicyVersion = 1<<31 - 1

// ErrPolicyVersionsExhausted refuses a new version of a policy that has used
// the highest version number a version can have.
var ErrPolicyVersionsExhausted = ConflictError{Resource: "policy", Message: "This policy has used every version number it can have. Create a new policy with these rules."}

// NextPolicyVersion is the number of the version after the highest positive
// one the policy holds (0 when it holds none), or why there is none. Versions
// stored before the contract required numbers from 1 may be zero or negative;
// they are history, never the base of an allocation, and the number is checked
// before it is made, not left to overflow the column.
func NextPolicyVersion(highest int) (int, error) {
	if highest >= MaxPolicyVersion {
		return 0, ErrPolicyVersionsExhausted
	}
	return max(highest, 0) + 1, nil
}

// ErrPolicyInUse refuses to archive a policy that a current assignment uses.
var ErrPolicyInUse = ConflictError{Resource: "policy", Message: "This policy is assigned. Assign another policy or unassign it everywhere it is used before archiving it."}
