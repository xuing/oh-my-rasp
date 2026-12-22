package control

import (
	"cmp"
	"encoding/base64"
	"fmt"
	"hash/fnv"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/ohmyrasp/control-plane/internal/tenancy"
)

// ScopeKind is how much of the fleet an assignment covers.
type ScopeKind string

const (
	ScopeInstallation ScopeKind = "installation"
	ScopeApplication  ScopeKind = "application"
	ScopeEnvironment  ScopeKind = "environment"
)

// PolicyScope is where a policy assignment applies: the installation, one
// application, or one environment of an application.
type PolicyScope struct {
	Kind          ScopeKind
	ApplicationID string
	EnvironmentID string
}

// Key identifies the scope among the installation's assignments.
func (s PolicyScope) Key() string {
	switch s.Kind {
	case ScopeApplication:
		return "application:" + s.ApplicationID
	case ScopeEnvironment:
		return "environment:" + s.EnvironmentID
	}
	return "installation"
}

// chainKeys lists the scopes that can decide what an agent runs, nearest first.
func chainKeys(appID string, envID string) [3]string {
	return [3]string{"environment:" + envID, "application:" + appID, "installation"}
}

// enclosingKeys lists the scopes that strictly contain s, nearest first.
func (s PolicyScope) enclosingKeys() []string {
	switch s.Kind {
	case ScopeEnvironment:
		return []string{"application:" + s.ApplicationID, "installation"}
	case ScopeApplication:
		return []string{"installation"}
	}
	return nil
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
// The installation's assignment decides what every application inherits, so
// every caller sees it.
func (s PolicyScope) visibleTo(scope tenancy.Scope) bool {
	return s.Kind == ScopeInstallation || scope.Allows(s.ApplicationID)
}

// ScopeView is a scope with the names the console shows for it.
type ScopeView struct {
	PolicyScope
	ApplicationName string
	EnvironmentName string
}

// PolicyRef names one version of a policy. RuleCount is the rules the version
// holds, read with the reference; it is zero when the version is missing or
// empty, and an assignment naming such a version is inconsistent.
type PolicyRef struct {
	PolicyID   string
	PolicyName string
	Version    int
	RuleCount  int
}

func (r *PolicyRef) same(other *PolicyRef) bool {
	return r != nil && other != nil && r.PolicyID == other.PolicyID && r.Version == other.Version
}

// PolicyAssignment is one change to what a scope runs. Without a target the
// scope stopped running its own policy and inherits its enclosing scope's. A
// canary (CanaryPercent below 100) sends the agents outside it to Baseline,
// the full assignment the scope ran when the canary started.
type PolicyAssignment struct {
	ID string
	// Revision is the installation revision the change produced; it orders
	// history.
	Revision      int64
	Scope         ScopeView
	Target        *PolicyRef
	CanaryPercent int
	Baseline      *PolicyRef
	RestoredFrom  string
	CreatedBy     RecordedActor
	CreatedAt     time.Time
	SupersededAt  *time.Time
}

// Clone returns the assignment with references and times of its own.
func (a PolicyAssignment) Clone() PolicyAssignment {
	for _, ref := range []**PolicyRef{&a.Target, &a.Baseline} {
		if *ref != nil {
			copied := **ref
			*ref = &copied
		}
	}
	a.SupersededAt = cloneTime(a.SupersededAt)
	return a
}

// CanaryShare is the percentage of agents a canary selects, 0 for an
// assignment that is not one.
func (a PolicyAssignment) CanaryShare() int {
	if a.canary() {
		return a.CanaryPercent
	}
	return 0
}

func (a PolicyAssignment) canary() bool { return a.Target != nil && a.CanaryPercent < 100 }

func (a PolicyAssignment) uses(policyID string) bool {
	return slices.Contains(a.policyIDs(), policyID)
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

// Assignments are an installation's current assignments by scope key,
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
	row, ok := a.decider(appID, envID)
	if !ok {
		return nil, nil
	}
	if err := row.consistent(); err != nil {
		return nil, err
	}
	ref, rollout := row.runs(CanaryBucket(agentID))
	return &EffectivePolicy{PolicyRef: *ref, ScopeKind: row.Scope.Kind, AssignmentID: row.ID, Rollout: rollout, AssignedAt: row.CreatedAt}, nil
}

// runs is the version an agent of the bucket runs when the assignment decides
// for it, nil for the zero assignment, and why.
func (a PolicyAssignment) runs(bucket int) (*PolicyRef, string) {
	switch {
	case !a.canary():
		return a.Target, RolloutFull
	case bucket < a.CanaryPercent:
		return a.Target, RolloutCanary
	}
	return a.Baseline, RolloutBaseline
}

// decider is the assignment that decides what the agents of the application
// and environment run: the nearest scope with a target.
func (a Assignments) decider(appID string, envID string) (PolicyAssignment, bool) {
	keys := chainKeys(appID, envID)
	return a.nearest(keys[:])
}

// nearest is the first assignment with a target among keys.
func (a Assignments) nearest(keys []string) (PolicyAssignment, bool) {
	for _, key := range keys {
		if row, ok := a[key]; ok && row.Target != nil {
			return row, true
		}
	}
	return PolicyAssignment{}, false
}

// consistent reports whether every version the assignment can send an agent to
// exists and holds rules, whichever side of a canary the agent is on.
func (a PolicyAssignment) consistent() error {
	switch {
	case a.Target == nil:
	case a.Target.RuleCount == 0, a.canary() && (a.Baseline == nil || a.Baseline.RuleCount == 0):
		return ErrInconsistentAssignment
	}
	return nil
}

// policyIDs lists the policies the assignment uses, each once.
func (a PolicyAssignment) policyIDs() []string {
	var ids []string
	for _, ref := range []*PolicyRef{a.Target, a.Baseline} {
		if ref != nil && !slices.Contains(ids, ref.PolicyID) {
			ids = append(ids, ref.PolicyID)
		}
	}
	return ids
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
	SortAssignments(rows)
	return rows
}

// SortAssignments orders the installation first, then applications, then
// environments, each by name.
func SortAssignments(rows []PolicyAssignment) {
	rank := map[ScopeKind]int{ScopeInstallation: 0, ScopeApplication: 1, ScopeEnvironment: 2}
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

// MaxPolicyVersion is the highest version number a policy can have: versions
// are stored as a PostgreSQL integer.
const MaxPolicyVersion = 1<<31 - 1

// AssignmentDraft is an assignment change before it is made. Assign names a
// policy version and, for a canary, a percentage; restore an earlier
// assignment of the scope; unassign nothing.
type AssignmentDraft struct {
	Scope  PolicyScope
	Action AssignmentAction
	// Every member an action may not take is nil when the change names none,
	// so an explicit "" or 0 is refused rather than read as absent.
	PolicyID *string
	Version  *int
	// CanaryPercent is nil for an assignment that covers every agent.
	CanaryPercent *int
	AssignmentID  *string
}

// Validate checks that the draft names what its action needs and nothing
// else. An assignment without a percentage covers every agent.
func (d AssignmentDraft) Validate() error {
	var fields []FieldError
	add := func(path string, code string, message string) {
		fields = append(fields, FieldError{Path: path, Code: code, Message: message})
	}
	needs := map[ScopeKind][2]bool{ScopeInstallation: {false, false}, ScopeApplication: {true, false}, ScopeEnvironment: {true, true}}
	if want, ok := needs[d.Scope.Kind]; !ok {
		add("/scope/kind", FieldInvalidFormat, "must be installation, application or environment")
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
	set := map[string]bool{"/policy_id": d.PolicyID != nil, "/version": d.Version != nil, "/canary_percent": d.CanaryPercent != nil, "/assignment_id": d.AssignmentID != nil}
	for _, path := range []string{"/policy_id", "/version", "/canary_percent", "/assignment_id"} {
		if ok && set[path] && !slices.Contains(members, path) {
			add(path, FieldNotAllowed, fmt.Sprintf("is not allowed with %s", d.Action))
		}
	}
	switch {
	case d.Action == AssignPolicy && d.policyID() == "":
		add("/policy_id", FieldRequired, "is required")
	case d.Action == RestoreAssignment && d.RestoredID() == "":
		add("/assignment_id", FieldRequired, "is required")
	}
	switch {
	case d.Action != AssignPolicy:
	case d.Version == nil:
		add("/version", FieldRequired, "is required")
	case *d.Version < 1 || *d.Version > MaxPolicyVersion:
		add("/version", FieldOutOfRange, fmt.Sprintf("must be between 1 and %d", MaxPolicyVersion))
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
	case scope.Kind != ScopeInstallation && !applicationFound:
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
	if d.Version == nil {
		return d.policyID(), 0
	}
	return d.policyID(), *d.Version
}

func (d AssignmentDraft) policyID() string {
	if d.PolicyID == nil {
		return ""
	}
	return *d.PolicyID
}

// RestoredID is the assignment a restore names.
func (d AssignmentDraft) RestoredID() string {
	if d.AssignmentID == nil {
		return ""
	}
	return *d.AssignmentID
}

// AssignableVersion is what a change needs to know about the version it
// targets, read with the rest of its facts.
type AssignableVersion struct {
	PolicyRef
	ApplicationID string
	Archived      bool
	PolicyFound   bool
	VersionFound  bool
}

// AssignmentFacts are the stored state an assignment change is decided
// against, read in one snapshot: under the installation lock for a change,
// in one repeatable-read transaction for a preview.
type AssignmentFacts struct {
	Revision int64
	// Scope is the change's scope, with its names; the store has checked that
	// it exists.
	Scope ScopeView
	// Current holds the current rows of the scope and of the scopes that
	// enclose it, which is everything a change is decided against besides
	// InnerCanary: a store never loads the scopes inside for a change.
	Current Assignments
	// InnerCanary is whether a scope inside this one runs a canary.
	InnerCanary bool
	// Inside holds the current rows with a target of the scopes inside this
	// one, which a change would not reach. Only a preview reads them, as it
	// names them in its answer; the number of them is the number of overrides
	// the installation has made.
	Inside Assignments
	Target AssignableVersion
	// Source is the assignment a restore names, nil when it does not exist.
	Source *PolicyAssignment
}

// ErrAssignmentNotInScope answers a restore that names an assignment which is
// not one of its scope's own.
var ErrAssignmentNotInScope = fmt.Errorf("%w: the assignment to restore is not one of this scope's", ErrNotFound)

// DecideAssignment is what a store answers a change with, under its lock: the
// source of a restore is checked first, so a caller who may not name it learns
// no more from a stale revision than from a current one; then the revision;
// then the change itself.
func DecideAssignment(draft AssignmentDraft, facts AssignmentFacts, expectedRevision int64) (PolicyAssignment, error) {
	if draft.Action == RestoreAssignment {
		if _, err := facts.restoreSource(draft.Scope); err != nil {
			return PolicyAssignment{}, err
		}
	}
	if expectedRevision != facts.Revision {
		return PolicyAssignment{}, ErrStaleAssignments
	}
	return PlanAssignment(draft, facts)
}

// restoreSource is the assignment a restore names, when it is one of the
// scope's own. A missing one and another scope's are the same answer.
func (f AssignmentFacts) restoreSource(scope PolicyScope) (*PolicyAssignment, error) {
	if f.Source == nil || f.Source.Scope.Key() != scope.Key() {
		return nil, ErrAssignmentNotInScope
	}
	return f.Source, nil
}

// PlanAssignment decides the row an assignment change writes, or why it
// cannot be made. The row has no id, revision or author yet. Whatever the
// scope's agents would fall back to, a canary's baseline or the enclosing
// assignment an unassigned scope inherits, must resolve: a stored reference
// that does not is never copied into a new row nor made to decide more
// agents. A full assignment needs no fallback, so it, or unassigning the
// broken row itself, repairs one.
func PlanAssignment(draft AssignmentDraft, facts AssignmentFacts) (PolicyAssignment, error) {
	row := PolicyAssignment{Scope: facts.Scope}
	current := facts.Current[draft.Scope.Key()]
	switch draft.Action {
	case UnassignPolicy:
		return row, facts.planUnassign(current)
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
		source, err := facts.restoreSource(draft.Scope)
		if err != nil {
			return PolicyAssignment{}, err
		}
		row.RestoredFrom = source.ID
		if source.Target == nil {
			return row, facts.planUnassign(current)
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
	case v.ApplicationID != "" && scope.Kind == ScopeInstallation:
		return InvalidField(policyPath, FieldNotAllowed, "names a policy of one application, which the installation cannot run")
	case v.ApplicationID != "" && v.ApplicationID != scope.ApplicationID:
		return InvalidField(policyPath, FieldNotAllowed, "names a policy of another application")
	case !v.VersionFound:
		return InvalidField(versionPath, FieldNotFound, "does not name a version of this policy")
	case v.RuleCount == 0:
		return InvalidField(versionPath, FieldNotAllowed, "names a version without rules")
	}
	return nil
}

// planUnassign checks that the scope runs a policy of its own and that what
// its agents would inherit instead resolves.
func (f AssignmentFacts) planUnassign(current PolicyAssignment) error {
	if current.Target == nil {
		return assignmentConflict("This scope runs no policy of its own to unassign.")
	}
	inherited, _ := f.Current.nearest(f.Scope.enclosingKeys())
	return inherited.consistent()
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
	if fallback.RuleCount == 0 {
		return PolicyAssignment{}, ErrInconsistentAssignment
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
	if f.InnerCanary {
		return nil, assignmentConflict("A scope inside this one runs a canary. Finish it or unassign it before starting another.")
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
	if row, ok := f.Current.nearest(scope.ChainKeys()); ok {
		baseline := *row.Target
		return &baseline, nil
	}
	return nil, assignmentConflict("A canary needs a policy every agent runs to fall back to. Assign one to this scope or an enclosing scope first.")
}

func assignmentConflict(message string) ConflictError {
	return ConflictError{Resource: "policy_assignment", Message: message}
}

// Deciders are the assignments that decide what the agents a change reaches
// run, before it and after it: row itself when it has a target, else the
// enclosing assignment the scope inherits. Either is zero when nothing is
// assigned.
func (f AssignmentFacts) Deciders(row PolicyAssignment) (before PolicyAssignment, after PolicyAssignment) {
	before, _ = f.Current.nearest(f.Scope.ChainKeys())
	if row.Target != nil {
		return before, row
	}
	after, _ = f.Current.nearest(f.Scope.enclosingKeys())
	return before, after
}

// AgentGroup counts agents a change reaches that run the same version before
// it, and the same version after it. LowestBucket is the lowest canary bucket
// among them.
type AgentGroup struct {
	LowestBucket int
	Agents       int
}

// PolicyChange is what a number of agents run before a change and after it;
// nil is no policy.
type PolicyChange struct {
	From   *PolicyRef
	To     *PolicyRef
	Agents int
}

// AssignmentPreview is what an assignment change would do now.
type AssignmentPreview struct {
	Revision       int64
	Target         *PolicyRef
	CanaryPercent  int
	Baseline       *PolicyRef
	AffectedAgents int
	Changes        []PolicyChange
	// SmallestCanaryPercent is the lowest percentage that reaches one of the
	// affected agents, 0 when there are none.
	SmallestCanaryPercent int
	OverriddenScopes      []ScopeView
}

// PreviewAssignment is what writing row would do to the agents it reaches.
// PlanAssignment has checked that whatever decides after it resolves.
func PreviewAssignment(row PolicyAssignment, facts AssignmentFacts, groups []AgentGroup) AssignmentPreview {
	preview := AssignmentPreview{Revision: facts.Revision, Target: row.Target, CanaryPercent: row.CanaryPercent, Baseline: row.Baseline, Changes: []PolicyChange{}, OverriddenScopes: []ScopeView{}}
	for _, other := range facts.Inside {
		preview.OverriddenScopes = append(preview.OverriddenScopes, other.Scope)
	}
	slices.SortFunc(preview.OverriddenScopes, func(x, y ScopeView) int {
		return cmp.Or(cmp.Compare(x.Kind, y.Kind), cmp.Compare(x.ApplicationName, y.ApplicationName), cmp.Compare(x.EnvironmentName, y.EnvironmentName))
	})
	before, after := facts.Deciders(row)
	for _, group := range groups {
		from, _ := before.runs(group.LowestBucket)
		to, _ := after.runs(group.LowestBucket)
		preview.AffectedAgents += group.Agents
		if smallest := group.LowestBucket + 1; preview.SmallestCanaryPercent == 0 || smallest < preview.SmallestCanaryPercent {
			preview.SmallestCanaryPercent = smallest
		}
		same := func(change PolicyChange) bool { return sameOrNone(change.From, from) && sameOrNone(change.To, to) }
		if i := slices.IndexFunc(preview.Changes, same); i >= 0 {
			preview.Changes[i].Agents += group.Agents
		} else {
			preview.Changes = append(preview.Changes, PolicyChange{From: from, To: to, Agents: group.Agents})
		}
	}
	return preview
}

func sameOrNone(a *PolicyRef, b *PolicyRef) bool { return a == nil && b == nil || a.same(b) }

// PolicyCoverage is what runs in one environment: the assignment in force
// there, nil when none is, and its agents that are not ignored by the version
// each is due to run.
type PolicyCoverage struct {
	ApplicationID string
	EnvironmentID string
	Assignment    *PolicyAssignment
	Agents        int
	Running       []PolicyShare
	// ReportingOnly counts the agents whose daemon reports monitor mode.
	ReportingOnly int
}

// PolicyShare is how many agents are due to run a version, or no policy (nil).
type PolicyShare struct {
	Policy *PolicyRef
	Agents int
}

// InForce is the assignment that decides what the environment's agents run,
// nil when none does.
func (a Assignments) InForce(appID string, envID string) *PolicyAssignment {
	if row, ok := a.decider(appID, envID); ok {
		return &row
	}
	return nil
}

// ChainKeys lists the scope and the scopes that enclose it, nearest first:
// the assignments a change at the scope is decided against, besides those
// of the scopes it encloses.
func (s PolicyScope) ChainKeys() []string {
	return append([]string{s.Key()}, s.enclosingKeys()...)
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
	tenancy.Scope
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

// ErrStaleAssignments refuses a change prepared against an earlier revision.
var ErrStaleAssignments = ConflictError{Resource: "policy_assignment", Field: "/expected_revision", FieldMessage: "is not the current revision",
	Message: "Policy assignments changed since this change was prepared. Review the change again."}

// AssignmentAuditDetails describes an assignment change for the audit log. The
// name is the policy's: the one assigned, or the one the scope stopped running.
func AssignmentAuditDetails(draft AssignmentDraft, facts AssignmentFacts, row PolicyAssignment) map[string]any {
	policy := cmp.Or(row.Target, facts.Current[draft.Scope.Key()].Target)
	details := map[string]any{"name": policy.PolicyName, "action": string(draft.Action), "scope": draft.Scope.Key(), "revision": row.Revision}
	if row.Scope.ApplicationName != "" {
		details["application_name"] = row.Scope.ApplicationName
	}
	if row.Scope.EnvironmentName != "" {
		details["environment_name"] = row.Scope.EnvironmentName
	}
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
