package control

import (
	"cmp"
	"encoding/base64"
	"fmt"
	"hash/fnv"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/ohmyrasp/control-plane/internal/tenancy"
)

// ScopeKind is how much of the fleet an assignment covers.
type ScopeKind string

const (
	ScopeOrganization ScopeKind = "organization"
	ScopeApplication  ScopeKind = "application"
	ScopeEnvironment  ScopeKind = "environment"
)

// PolicyScope is where a policy assignment applies: the organization, one
// application, or one environment of an application.
type PolicyScope struct {
	Kind          ScopeKind
	ApplicationID string
	EnvironmentID string
}

// Key identifies the scope among the organization's assignments.
func (s PolicyScope) Key() string {
	switch s.Kind {
	case ScopeApplication:
		return "application:" + s.ApplicationID
	case ScopeEnvironment:
		return "environment:" + s.EnvironmentID
	}
	return "organization"
}

// chainKeys lists the scopes that can decide what an agent runs, nearest first.
func chainKeys(appID string, envID string) [3]string {
	return [3]string{"environment:" + envID, "application:" + appID, "organization"}
}

// enclosingKeys lists the scopes that strictly contain s, nearest first.
func (s PolicyScope) enclosingKeys() []string {
	switch s.Kind {
	case ScopeEnvironment:
		return []string{"application:" + s.ApplicationID, "organization"}
	case ScopeApplication:
		return []string{"organization"}
	}
	return nil
}

// encloses reports whether s strictly contains other.
func (s PolicyScope) encloses(other PolicyScope) bool {
	return slices.Contains(other.enclosingKeys(), s.Key())
}

// covers reports whether an agent of the application and environment is inside s.
func (s PolicyScope) covers(appID string, envID string) bool {
	switch s.Kind {
	case ScopeApplication:
		return appID == s.ApplicationID
	case ScopeEnvironment:
		return envID == s.EnvironmentID
	}
	return true
}

// visibleTo reports whether a caller limited to scope sees assignments of s.
// The organization's assignment decides what every application inherits, so
// every caller sees it.
func (s PolicyScope) visibleTo(scope tenancy.Scope) bool {
	return s.Kind == ScopeOrganization || scope.Allows(s.ApplicationID)
}

// ScopeView is a scope with the names the console shows for it.
type ScopeView struct {
	PolicyScope
	ApplicationName string
	EnvironmentName string
}

// PolicyRef names one version of a policy.
type PolicyRef struct {
	PolicyID   string
	PolicyName string
	Version    int
}

func (r *PolicyRef) same(other *PolicyRef) bool {
	return r != nil && other != nil && r.PolicyID == other.PolicyID && r.Version == other.Version
}

// Actor is who made a change: a user, or the system for a change no user made
// (the upgrade that converted earlier assignments).
type Actor struct {
	Kind  string
	ID    string
	Name  string
	Email string
}

// ActorFor names the user with the id, or the system when there is none. The
// name and email are empty once the account is deleted.
func ActorFor(userID string, name string, email string) Actor {
	if userID == "" {
		return Actor{Kind: "system"}
	}
	return Actor{Kind: "user", ID: userID, Name: name, Email: email}
}

// PolicyAssignment is one change to what a scope runs. Without a target the
// scope stopped running its own policy and inherits its enclosing scope's. A
// canary (CanaryPercent below 100) sends the agents outside it to Baseline,
// the full assignment the scope ran when the canary started.
type PolicyAssignment struct {
	ID string
	// Revision is the organization revision the change produced; it orders
	// history.
	Revision      int64
	Scope         ScopeView
	Target        *PolicyRef
	CanaryPercent int
	Baseline      *PolicyRef
	RestoredFrom  string
	CreatedBy     Actor
	CreatedAt     time.Time
	SupersededAt  *time.Time
}

func (a PolicyAssignment) canary() bool { return a.Target != nil && a.CanaryPercent < 100 }

func (a PolicyAssignment) uses(policyID string) bool {
	return (a.Target != nil && a.Target.PolicyID == policyID) || (a.Baseline != nil && a.Baseline.PolicyID == policyID)
}

// Rollout says why an agent runs the version it runs.
const (
	RolloutFull     = "full"
	RolloutCanary   = "canary"
	RolloutBaseline = "baseline"
)

// EffectivePolicy is what one agent runs and which assignment decided it.
type EffectivePolicy struct {
	PolicyRef
	ScopeKind    ScopeKind
	AssignmentID string
	Rollout      string
	AssignedAt   time.Time
}

// AgentPolicy is the document an agent pulls: the version its effective
// assignment selects, or no policy (PolicyID empty, Version 0).
type AgentPolicy struct {
	PolicyID   string
	Version    int
	Rules      []Rule
	CreatedAt  time.Time
	AssignedAt time.Time
	Config     ApplicationConfig
}

// ErrInconsistentAssignment reports stored assignments that do not resolve.
// Agents keep running what they have rather than receive a guess.
var ErrInconsistentAssignment = fmt.Errorf("%w: policy assignments are inconsistent", ErrUnavailable)

// CanaryBucket places an agent in 0..99: FNV-1a 32-bit over the UTF-8 bytes of
// its id, modulo 100. An agent that registers again gets a new id and so may
// change buckets.
func CanaryBucket(agentID string) int {
	hash := fnv.New32a()
	_, _ = hash.Write([]byte(agentID))
	return int(hash.Sum32() % 100)
}

// Assignments are an organization's current assignments by scope key,
// including rows that unassigned a scope.
type Assignments map[string]PolicyAssignment

func NewAssignments(rows []PolicyAssignment) Assignments {
	current := make(Assignments, len(rows))
	for _, row := range rows {
		current[row.Scope.Key()] = row
	}
	return current
}

// Resolve returns what an agent runs, nil when nothing is assigned. The
// nearest scope with a target decides; a canary sends agents whose bucket is
// below its percentage to the target and the others to its baseline.
func (a Assignments) Resolve(agentID string, appID string, envID string) (*EffectivePolicy, error) {
	effective, _, err := a.resolve(agentID, appID, envID)
	return effective, err
}

func (a Assignments) resolve(agentID string, appID string, envID string) (*EffectivePolicy, string, error) {
	for _, key := range chainKeys(appID, envID) {
		row, ok := a[key]
		if !ok || row.Target == nil {
			continue
		}
		effective := &EffectivePolicy{PolicyRef: *row.Target, ScopeKind: row.Scope.Kind, AssignmentID: row.ID, Rollout: RolloutFull, AssignedAt: row.CreatedAt}
		switch {
		case !row.canary():
		case CanaryBucket(agentID) < row.CanaryPercent:
			effective.Rollout = RolloutCanary
		case row.Baseline == nil:
			return nil, key, ErrInconsistentAssignment
		default:
			effective.PolicyRef, effective.Rollout = *row.Baseline, RolloutBaseline
		}
		return effective, key, nil
	}
	return nil, "", nil
}

// overrides reports whether a scope with its own target sits between an
// agent and scope, so a change at scope does not reach the agent.
func (a Assignments) overrides(scope PolicyScope, appID string, envID string) bool {
	for _, key := range chainKeys(appID, envID) {
		if key == scope.Key() {
			return false
		}
		if row, ok := a[key]; ok && row.Target != nil {
			return true
		}
	}
	return false
}

// VisibleTo returns the assignments a caller limited to scope sees, in the
// order the console lists them.
func (a Assignments) VisibleTo(scope tenancy.Scope) []PolicyAssignment {
	rows := make([]PolicyAssignment, 0, len(a))
	for _, row := range a {
		if row.Scope.visibleTo(scope) {
			rows = append(rows, row)
		}
	}
	sortAssignments(rows)
	return rows
}

// sortAssignments orders the organization first, then applications, then
// environments, each by name.
func sortAssignments(rows []PolicyAssignment) {
	rank := map[ScopeKind]int{ScopeOrganization: 0, ScopeApplication: 1, ScopeEnvironment: 2}
	slices.SortFunc(rows, func(x, y PolicyAssignment) int {
		return cmp.Or(
			cmp.Compare(rank[x.Scope.Kind], rank[y.Scope.Kind]),
			cmp.Compare(x.Scope.ApplicationName, y.Scope.ApplicationName),
			cmp.Compare(x.Scope.EnvironmentName, y.Scope.EnvironmentName),
			cmp.Compare(x.ID, y.ID),
		)
	})
}

// AssignmentAction is what an assignment change does.
type AssignmentAction string

const (
	AssignPolicy      AssignmentAction = "assign"
	RestoreAssignment AssignmentAction = "restore"
	UnassignPolicy    AssignmentAction = "unassign"
)

// AssignmentDraft is an assignment change before it is made. Assign names a
// policy version and, for a canary, a percentage; restore an earlier
// assignment of the scope; unassign nothing.
type AssignmentDraft struct {
	Scope    PolicyScope
	Action   AssignmentAction
	PolicyID string
	Version  int
	// CanaryPercent is nil for an assignment that covers every agent, so an
	// explicit 0 is refused rather than read as a full rollout.
	CanaryPercent *int
	AssignmentID  string
}

// Validate checks that the draft names what its action needs and nothing
// else. An assignment without a percentage covers every agent.
func (d AssignmentDraft) Validate() error {
	var fields []FieldError
	add := func(path string, code string, message string) {
		fields = append(fields, FieldError{Path: path, Code: code, Message: message})
	}
	needs := map[ScopeKind][2]bool{ScopeOrganization: {false, false}, ScopeApplication: {true, false}, ScopeEnvironment: {true, true}}
	if want, ok := needs[d.Scope.Kind]; !ok {
		add("/scope/kind", FieldInvalidFormat, "must be organization, application or environment")
	} else {
		for i, member := range []struct{ path, value string }{{"/scope/application_id", d.Scope.ApplicationID}, {"/scope/environment_id", d.Scope.EnvironmentID}} {
			switch {
			case want[i] && member.value == "":
				add(member.path, FieldRequired, "is required for this scope")
			case !want[i] && member.value != "":
				add(member.path, FieldNotAllowed, "is not allowed for this scope")
			}
		}
	}
	allowed := map[AssignmentAction][]string{AssignPolicy: {"/policy_id", "/version", "/canary_percent"}, RestoreAssignment: {"/assignment_id"}, UnassignPolicy: {}}
	members, ok := allowed[d.Action]
	if !ok {
		add("/action", FieldInvalidFormat, "must be assign, restore or unassign")
	}
	set := map[string]bool{"/policy_id": d.PolicyID != "", "/version": d.Version != 0, "/canary_percent": d.CanaryPercent != nil, "/assignment_id": d.AssignmentID != ""}
	for _, path := range []string{"/policy_id", "/version", "/canary_percent", "/assignment_id"} {
		if ok && set[path] && !slices.Contains(members, path) {
			add(path, FieldNotAllowed, fmt.Sprintf("is not allowed with %s", d.Action))
		}
	}
	switch {
	case d.Action == AssignPolicy && d.PolicyID == "":
		add("/policy_id", FieldRequired, "is required")
	case d.Action == RestoreAssignment && d.AssignmentID == "":
		add("/assignment_id", FieldRequired, "is required")
	}
	switch {
	case d.Action != AssignPolicy:
	case d.Version == 0:
		add("/version", FieldRequired, "is required")
	case d.Version < 0:
		add("/version", FieldOutOfRange, "must be at least 1")
	}
	if d.CanaryPercent != nil && (*d.CanaryPercent < 1 || *d.CanaryPercent > 100) {
		add("/canary_percent", FieldOutOfRange, "must be between 1 and 100")
	}
	if len(fields) > 0 {
		return ValidationError{Fields: fields}
	}
	return nil
}

// ScopeNotFound reports a scope whose application or environment does not
// exist, or whose environment belongs to another application.
func ScopeNotFound(scope PolicyScope, applicationFound bool, environmentFound bool) error {
	switch {
	case scope.Kind != ScopeOrganization && !applicationFound:
		return InvalidField("/scope/application_id", FieldNotFound, "does not name an application")
	case scope.Kind == ScopeEnvironment && !environmentFound:
		return InvalidField("/scope/environment_id", FieldNotFound, "does not name an environment of this application")
	}
	return nil
}

// TargetOf names the policy version the change would assign: the draft's own,
// or for a restore the one the restored assignment used.
func (d AssignmentDraft) TargetOf(source *PolicyAssignment) (string, int) {
	if d.Action == RestoreAssignment {
		if source == nil || source.Target == nil {
			return "", 0
		}
		return source.Target.PolicyID, source.Target.Version
	}
	return d.PolicyID, d.Version
}

// AssignableVersion is what a change needs to know about the version it
// targets, read with the rest of its facts.
type AssignableVersion struct {
	PolicyRef
	ApplicationID string
	Archived      bool
	PolicyFound   bool
	VersionFound  bool
	RuleCount     int
}

// AssignmentFacts are the stored state an assignment change is decided
// against, read in one snapshot: under the organization lock for a change,
// in one repeatable-read transaction for a preview.
type AssignmentFacts struct {
	Revision int64
	// Scope is the change's scope, with its names; the store has checked that
	// it exists.
	Scope   ScopeView
	Current Assignments
	Target  AssignableVersion
	// Source is the assignment a restore names, nil when it does not exist.
	Source *PolicyAssignment
}

// ErrAssignmentNotInScope answers a restore that names an assignment which is
// not one of its scope's own.
var ErrAssignmentNotInScope = fmt.Errorf("%w: the assignment to restore is not one of this scope's", ErrNotFound)

// PlanAssignment decides the row an assignment change writes, or why it
// cannot be made. The row has no id, revision or author yet.
func PlanAssignment(draft AssignmentDraft, facts AssignmentFacts) (PolicyAssignment, error) {
	row := PolicyAssignment{Scope: facts.Scope}
	current := facts.Current[draft.Scope.Key()]
	switch draft.Action {
	case UnassignPolicy:
		return row, requireOwnTarget(current)
	case AssignPolicy:
		if err := facts.Target.assignableTo(draft.Scope, "/policy_id", "/version"); err != nil {
			return PolicyAssignment{}, err
		}
		percent := 100
		if draft.CanaryPercent != nil {
			percent = *draft.CanaryPercent
		}
		return facts.planTarget(row, percent, nil)
	case RestoreAssignment:
		source := facts.Source
		if source == nil || source.Scope.Key() != draft.Scope.Key() {
			return PolicyAssignment{}, ErrAssignmentNotInScope
		}
		row.RestoredFrom = source.ID
		if source.Target == nil {
			return row, requireOwnTarget(current)
		}
		if err := facts.Target.assignableTo(draft.Scope, "/assignment_id", "/assignment_id"); err != nil {
			return PolicyAssignment{}, err
		}
		baseline := source.Baseline
		if baseline == nil {
			baseline = &PolicyRef{}
		}
		return facts.planTarget(row, source.CanaryPercent, baseline)
	}
	return PolicyAssignment{}, InvalidField("/action", FieldInvalidFormat, "must be assign, restore or unassign")
}

func (v AssignableVersion) assignableTo(scope PolicyScope, policyPath string, versionPath string) error {
	switch {
	case !v.PolicyFound:
		return InvalidField(policyPath, FieldNotFound, "does not name a policy")
	case v.Archived:
		return InvalidField(policyPath, FieldNotAllowed, "names an archived policy")
	case v.ApplicationID != "" && scope.Kind == ScopeOrganization:
		return InvalidField(policyPath, FieldNotAllowed, "names a policy of one application, which the organization cannot run")
	case v.ApplicationID != "" && v.ApplicationID != scope.ApplicationID:
		return InvalidField(policyPath, FieldNotAllowed, "names a policy of another application")
	case !v.VersionFound:
		return InvalidField(versionPath, FieldNotFound, "does not name a version of this policy")
	case v.RuleCount == 0:
		return InvalidField(versionPath, FieldNotAllowed, "names a version without rules")
	}
	return nil
}

func requireOwnTarget(current PolicyAssignment) error {
	if current.Target == nil {
		return assignmentConflict("This scope runs no policy of its own to unassign.")
	}
	return nil
}

// planTarget completes a row that assigns the target at percent. restored is
// the baseline a restored canary captured, nil for a new assignment.
func (f AssignmentFacts) planTarget(row PolicyAssignment, percent int, restored *PolicyRef) (PolicyAssignment, error) {
	target := f.Target.PolicyRef
	row.Target, row.CanaryPercent = &target, percent
	if percent >= 100 {
		row.CanaryPercent = 100
		return row, nil
	}
	fallback, err := f.canaryFallback(target)
	if err != nil {
		return PolicyAssignment{}, err
	}
	if restored != nil && !restored.same(fallback) {
		return PolicyAssignment{}, assignmentConflict("The canary to restore fell back to a version this scope no longer runs. Review the scope and start the canary again.")
	}
	row.Baseline = fallback
	return row, nil
}

// canaryFallback is what the agents outside a canary of target at the scope
// would run: the current canary's baseline when only its percentage changes,
// else the full assignment the scope runs now. It is captured in the row and
// never resolved again.
func (f AssignmentFacts) canaryFallback(target PolicyRef) (*PolicyRef, error) {
	scope := f.Scope.PolicyScope
	for _, key := range scope.enclosingKeys() {
		if f.Current[key].canary() {
			return nil, assignmentConflict("A scope enclosing this one runs a canary. Finish it or unassign it before starting another.")
		}
	}
	for _, row := range f.Current {
		if row.canary() && scope.encloses(row.Scope.PolicyScope) {
			return nil, assignmentConflict("A scope inside this one runs a canary. Finish it or unassign it before starting another.")
		}
	}
	current := f.Current[scope.Key()]
	if current.canary() {
		if !current.Target.same(&target) {
			return nil, assignmentConflict("This scope runs a canary of another version. Assign a policy to every agent here, or unassign, before starting a new canary.")
		}
		if current.Baseline == nil {
			return nil, ErrInconsistentAssignment
		}
		baseline := *current.Baseline
		return &baseline, nil
	}
	for _, key := range append([]string{scope.Key()}, scope.enclosingKeys()...) {
		if row := f.Current[key]; row.Target != nil {
			baseline := *row.Target
			return &baseline, nil
		}
	}
	return nil, assignmentConflict("A canary needs a policy every agent runs to fall back to. Assign one to this scope or an enclosing scope first.")
}

func assignmentConflict(message string) ConflictError {
	return ConflictError{Resource: "policy_assignment", Message: message}
}

// AgentPlacement is where an agent sits, all a preview needs to know of it.
type AgentPlacement struct {
	ID            string
	ApplicationID string
	EnvironmentID string
}

// AssignmentPreview is what an assignment change would do now.
type AssignmentPreview struct {
	Revision          int64
	Target            *PolicyRef
	CanaryPercent     int
	Baseline          *PolicyRef
	AffectedAgents    int
	TargetAgents      int
	BaselineAgents    int
	UnprotectedAgents int
	OverriddenScopes  []ScopeView
}

// PreviewAssignment counts what writing row would do to the agents: those it
// decides (inside the scope and not overridden by an enclosed scope's own
// assignment), how many of them would run the target or the baseline, and how
// many would be left with no policy.
func PreviewAssignment(row PolicyAssignment, facts AssignmentFacts, agents []AgentPlacement) (AssignmentPreview, error) {
	scope := row.Scope.PolicyScope
	after := maps.Clone(facts.Current)
	if after == nil {
		after = Assignments{}
	}
	after[scope.Key()] = row
	preview := AssignmentPreview{Revision: facts.Revision, Target: row.Target, Baseline: row.Baseline, OverriddenScopes: []ScopeView{}}
	if row.Target != nil {
		preview.CanaryPercent = row.CanaryPercent
	}
	for _, other := range facts.Current {
		if other.Target != nil && scope.encloses(other.Scope.PolicyScope) {
			preview.OverriddenScopes = append(preview.OverriddenScopes, other.Scope)
		}
	}
	slices.SortFunc(preview.OverriddenScopes, func(x, y ScopeView) int {
		return cmp.Or(cmp.Compare(x.Kind, y.Kind), cmp.Compare(x.ApplicationName, y.ApplicationName), cmp.Compare(x.EnvironmentName, y.EnvironmentName))
	})
	for _, agent := range agents {
		if !scope.covers(agent.ApplicationID, agent.EnvironmentID) || facts.Current.overrides(scope, agent.ApplicationID, agent.EnvironmentID) {
			continue
		}
		preview.AffectedAgents++
		effective, decidedBy, err := after.resolve(agent.ID, agent.ApplicationID, agent.EnvironmentID)
		switch {
		case err != nil:
			return AssignmentPreview{}, err
		case effective == nil:
			preview.UnprotectedAgents++
		case decidedBy != scope.Key():
		case effective.Rollout == RolloutBaseline:
			preview.BaselineAgents++
		default:
			preview.TargetAgents++
		}
	}
	return preview, nil
}

// AssignmentList is the current assignments a caller sees and the revision
// they were read at.
type AssignmentList struct {
	Items    []PolicyAssignment
	Revision int64
}

type AssignmentQuery struct {
	tenancy.Scope
	ApplicationID string
}

// Matches reports whether a listed assignment belongs to the query: with an
// application, the organization's, the application's and its environments'.
func (q AssignmentQuery) Matches(row PolicyAssignment) bool {
	return q.ApplicationID == "" || row.Scope.Kind == ScopeOrganization || row.Scope.ApplicationID == q.ApplicationID
}

type AssignmentHistoryQuery struct {
	Scope  PolicyScope
	Limit  int
	Before int64 // revision the page starts below; 0 is the newest
}

type AssignmentPage struct {
	Items      []PolicyAssignment
	NextCursor string
}

// HistoryCursor is the opaque cursor of a history page that continues below
// revision. It names its scope, so it cannot page another scope's history.
func HistoryCursor(scope PolicyScope, revision int64) string {
	return base64.RawURLEncoding.EncodeToString([]byte(scope.Key() + "|" + strconv.FormatInt(revision, 10)))
}

// ParseHistoryCursor reads a cursor HistoryCursor issued for scope.
func ParseHistoryCursor(scope PolicyScope, cursor string) (int64, error) {
	invalid := InvalidField("/cursor", FieldInvalidFormat, "is not a cursor this list issued")
	raw, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil {
		return 0, invalid
	}
	key, revision, ok := strings.Cut(string(raw), "|")
	if !ok || key != scope.Key() {
		return 0, invalid
	}
	value, err := strconv.ParseInt(revision, 10, 64)
	if err != nil || value <= 0 {
		return 0, invalid
	}
	return value, nil
}

// PageHistory cuts a scope's assignments, newest first and already starting
// below the query's revision, to one page.
func PageHistory(rows []PolicyAssignment, query AssignmentHistoryQuery) AssignmentPage {
	page := AssignmentPage{Items: rows}
	if len(rows) > query.Limit {
		page.Items = rows[:query.Limit]
		page.NextCursor = HistoryCursor(query.Scope, page.Items[len(page.Items)-1].Revision)
	}
	return page
}

// PolicySummary is a policy as the list shows it. AssignmentCount counts the
// current assignments the caller sees that use it as target or baseline.
type PolicySummary struct {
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
	CreatedBy *Actor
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

// UsedBy lists the current assignments that use a policy as target or
// baseline, of the scopes a caller limited to scope sees.
func (a Assignments) UsedBy(policyID string, scope tenancy.Scope) []PolicyAssignment {
	var rows []PolicyAssignment
	for _, row := range a.VisibleTo(scope) {
		if row.uses(policyID) {
			rows = append(rows, row)
		}
	}
	return rows
}

// PolicyDraft is a policy to create. Without rules its first version holds
// the default rules.
type PolicyDraft struct {
	Name          string
	Description   string
	ApplicationID string
	Rules         []Rule
	Note          string
}

// PolicyPatch changes the members that are set.
type PolicyPatch struct {
	Name        *string
	Description *string
	Archived    *bool
}

type PolicyQuery struct {
	tenancy.Scope
	Archived bool
}

// Visible reports whether a policy owned by the application (none for an
// organization-wide policy) is visible to the query's caller.
func (q PolicyQuery) Visible(applicationID string) bool {
	return applicationID == "" || q.Scope.Allows(applicationID)
}

// Limits on what a policy and its versions are called and described with.
const (
	MaxPolicyNameLength        = 80
	MaxPolicyDescriptionLength = 500
	MaxVersionNoteLength       = 200
)

// RestoredDefaultsNote is the note of a version made by restoring the default rules.
const RestoredDefaultsNote = "Restored default rules"

// NormalizePolicyDraft trims a draft and checks its members. Without rules
// the first version holds the default rules.
func NormalizePolicyDraft(draft PolicyDraft) (PolicyDraft, error) {
	var fields []FieldError
	draft.Name, fields = checkPolicyName(draft.Name, fields)
	draft.Description, fields = checkLength("/description", draft.Description, MaxPolicyDescriptionLength, fields)
	draft.Note, fields = checkLength("/note", draft.Note, MaxVersionNoteLength, fields)
	draft.ApplicationID = strings.TrimSpace(draft.ApplicationID)
	if draft.Rules == nil {
		draft.Rules = DefaultPolicyRules()
	}
	if len(fields) > 0 {
		return PolicyDraft{}, ValidationError{Fields: fields}
	}
	return draft, nil
}

// NormalizePolicyPatch trims a patch and checks the members it sets.
func NormalizePolicyPatch(patch PolicyPatch) (PolicyPatch, error) {
	var fields []FieldError
	if patch.Name == nil && patch.Description == nil && patch.Archived == nil {
		fields = append(fields, FieldError{Path: "", Code: FieldRequired, Message: "must change at least one member"})
	}
	if patch.Name != nil {
		var name string
		name, fields = checkPolicyName(*patch.Name, fields)
		patch.Name = &name
	}
	if patch.Description != nil {
		var description string
		description, fields = checkLength("/description", *patch.Description, MaxPolicyDescriptionLength, fields)
		patch.Description = &description
	}
	if len(fields) > 0 {
		return PolicyPatch{}, ValidationError{Fields: fields}
	}
	return patch, nil
}

// NormalizeVersionNote trims a version note and checks its length.
func NormalizeVersionNote(note string) (string, error) {
	note, fields := checkLength("/note", note, MaxVersionNoteLength, nil)
	if len(fields) > 0 {
		return "", ValidationError{Fields: fields}
	}
	return note, nil
}

func checkPolicyName(name string, fields []FieldError) (string, []FieldError) {
	name = strings.TrimSpace(name)
	if name == "" {
		return name, append(fields, FieldError{Path: "/name", Code: FieldRequired, Message: "is required"})
	}
	return checkLength("/name", name, MaxPolicyNameLength, fields)
}

func checkLength(path string, value string, limit int, fields []FieldError) (string, []FieldError) {
	value = strings.TrimSpace(value)
	if utf8.RuneCountInString(value) > limit {
		fields = append(fields, FieldError{Path: path, Code: FieldTooLong, Message: fmt.Sprintf("must be at most %d characters", limit)})
	}
	return value, fields
}

// ApplyPolicyPatch sets the patched members on a policy and returns the
// audit details of the change.
func ApplyPolicyPatch(policy *PolicySummary, patch PolicyPatch, now time.Time) map[string]any {
	details := map[string]any{}
	if patch.Name != nil {
		policy.Name, details["name"] = *patch.Name, *patch.Name
	}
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
	validation := ValidateRules(rules)
	if !validation.Valid {
		return nil, "", ValidationError{Fields: validation.Problems}
	}
	stored := MintRuleIDs(policyID, NormalizeRules(rules))
	return stored, RulesDigest(stored), nil
}

// DigestRules is the digest a version of the policy holding rules is found
// by, for versions stored before digests were.
func DigestRules(policyID string, rules []Rule) string {
	return RulesDigest(MintRuleIDs(policyID, NormalizeRules(rules)))
}

// ErrStaleAssignments refuses a change prepared against an earlier revision.
var ErrStaleAssignments = ConflictError{Resource: "policy_assignment", Field: "/expected_revision", Message: "Policy assignments changed since this change was prepared. Review the change again."}

// AssignmentAuditDetails describes an assignment change for the audit log.
func AssignmentAuditDetails(draft AssignmentDraft, row PolicyAssignment) map[string]any {
	details := map[string]any{"action": string(draft.Action), "scope": draft.Scope.Key(), "revision": row.Revision}
	if row.Target != nil {
		details["policy_id"], details["version"], details["canary_percent"] = row.Target.PolicyID, row.Target.Version, row.CanaryPercent
	}
	if row.Baseline != nil {
		details["baseline_policy_id"], details["baseline_version"] = row.Baseline.PolicyID, row.Baseline.Version
	}
	if row.RestoredFrom != "" {
		details["restored_from"] = row.RestoredFrom
	}
	return details
}

// ErrPolicyArchived refuses a new version of an archived policy.
var ErrPolicyArchived = ConflictError{Resource: "policy", Message: "This policy is archived. Restore it before changing its rules."}

// ErrPolicyInUse refuses to archive a policy that a current assignment uses.
var ErrPolicyInUse = ConflictError{Resource: "policy", Message: "This policy is assigned. Assign another policy or unassign it everywhere it is used before archiving it."}
