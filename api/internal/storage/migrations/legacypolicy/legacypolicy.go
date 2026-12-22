// Package legacypolicy converts the policy pointers of release v0.4.0 to
// policy assignments: the Go half of the migration that replaces one with the
// other.
//
// A conversion is exact or it is refused. In v0.4.0 an agent enforced the
// version its own row pointed at, or the organization's when it pointed at
// none, and the Java agent then applied that version's rollout state: a
// status other than active or canary ignored every detection, and a canary
// below 100% enforced only for the hosts whose String.hashCode bucket fell
// inside it. Assignments give an agent the nearest assignment of its
// environment, application or organization, and place canaries by another
// hash. So the plan carries a pointer over only where every agent of the
// scope, present and future, ends up enforcing the rules it enforced, and
// names everything else for the operator to settle on v0.4.0 first.
package legacypolicy

import (
	"cmp"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"

	"github.com/ohmyrasp/control-plane/internal/storage/migrations/preflight"
)

// ref names a policy version. The zero ref is no policy: the agent runs its
// protection settings alone.
type ref struct {
	policy  string
	version int
}

// pointer is a policy pointer as a row stores it: either column may be NULL.
type pointer struct {
	policy  string // "" for NULL
	version int    // 0 for NULL
}

// set reports whether v0.4.0 read the pointer as naming a version: it took an
// empty policy or a version of 0 for no pointer, wherever it read one.
func (p pointer) set() bool { return p.policy != "" && p.version != 0 }

// scope is an organization, a live application or an environment of one.
type scope struct {
	kind         string // organization, application or environment
	id           string
	organization string
	application  string // "" at the organization
	pointer      pointer
}

func (s scope) key() string {
	if s.kind == "organization" {
		return "organization"
	}
	return s.kind + ":" + s.id
}

func (s scope) String() string { return s.kind + " " + s.id }

// place identifies a scope among the organizations a database holds.
type place struct{ organization, key string }

func (s scope) place() place { return place{s.organization, s.key()} }

// agent is an agent of a live application.
type agent struct {
	id           string
	organization string
	application  string
	environment  string
	pointer      pointer
}

// version is a policy version with what decides whether agents enforced it
// and whether a scope may be assigned it.
type version struct {
	name         string // the policy's
	organization string
	application  string // the application the policy belongs to, "" for any
	archived     bool
	status       string
	canary       int
	rules        int
}

// installation is what the conversion reads: scopes from the organization
// down, and agents by id.
type installation struct {
	scopes   []scope
	agents   []agent
	versions map[ref]version
}

// assignment is a row of policy_assignments the conversion writes: every
// agent of the scope runs the version.
type assignment struct {
	scope  scope
	target ref
}

type plan struct {
	assignments []assignment
	refusals    []preflight.Refusal
}

const onLastRelease = "On release v0.4.0, "

// planConversion works out the assignments that leave every agent enforcing
// what it enforced, or the refusals that say why they cannot.
func planConversion(in installation) plan {
	var found findings

	// enforced is the version the agents holding a pointer enforced, the zero
	// ref when they enforced none, and false when they enforced it in a way
	// assignments cannot repeat. where says who holds the pointer.
	enforced := func(p pointer, where string) (ref, bool) {
		at := ref{p.policy, p.version}
		v, exists := in.versions[at]
		switch {
		case !p.set():
			return ref{}, true
		case p.version < 0:
			found.add(fmt.Sprintf("version %d of policy %s", p.version, p.policy), "no release wrote a pointer to a version below 1", where,
				onLastRelease+"roll out the version that should run there, then upgrade.")
			return ref{}, false
		case !exists:
			return ref{}, true // v0.4.0 served the holder no policy
		case v.status != "active" && v.status != "canary":
			found.add(describe(at, v), "it is "+v.status+" and still assigned: v0.4.0 agents ignore every detection under a version in that state, which no assignment makes them do", where,
				onLastRelease+"roll out the version that should run there, then upgrade.")
			return ref{}, false
		case v.canary < 100:
			found.add(describe(at, v), fmt.Sprintf("it is a canary at %d%%: v0.4.0 chooses the hosts inside a canary by a hash this build does not use, so the same hosts cannot be kept in it", v.canary), where,
				onLastRelease+"finish the rollout at 100% or roll the policy back, then upgrade.")
			return ref{}, false
		case v.rules == 0:
			return ref{}, true // enforced, and it holds no rule
		}
		return at, true
	}

	// A live scope's pointer becomes an assignment when its agents enforced a
	// version and the scope may be assigned it. A pointer to a version that
	// holds no rule, or to none that exists, made its agents run no policy
	// and hid the scopes above: it stops inheritance, which no assignment
	// does.
	var assignments []assignment
	assigned := map[place]ref{}
	stops := map[place]scope{}
	organizations := map[string]pointer{}
	for _, s := range in.scopes {
		if s.kind == "organization" {
			organizations[s.id] = s.pointer
		}
		if !s.pointer.set() {
			continue
		}
		target, ok := enforced(s.pointer, "at "+s.String())
		switch {
		case !ok:
		case target == ref{}:
			stops[s.place()] = s
		default:
			v := in.versions[target]
			var why string
			switch {
			case v.organization != s.organization:
				why = "belongs to another organization"
			case v.archived:
				why = "is archived"
			case v.application != "" && v.application != s.application:
				why = "belongs to application " + v.application
			}
			if why != "" {
				found.add(describe(target, v), "its policy "+why+", so it cannot be assigned where it is enforced", "at "+s.String(),
					onLastRelease+"roll out a policy that scope may run, then upgrade.")
				continue
			}
			assigned[s.place()] = target
			assignments = append(assignments, assignment{scope: s, target: target})
		}
	}
	// A pointer that was refused leaves its scope's assignment unknown, so
	// nothing is compared with it; the agents' own pointers are still judged,
	// so one report names everything.
	judged := len(found.order) == 0

	agents := map[string][]agent{}
	for _, g := range in.agents {
		agents[g.environment] = append(agents[g.environment], g)
	}
	for _, s := range in.scopes {
		if s.kind != "environment" {
			continue
		}
		// What the nearest assignment gives the environment's agents must be
		// what an agent registering there got, and what each agent there has.
		chain := []place{s.place(), {s.organization, "application:" + s.application}, {s.organization, "organization"}}
		var after ref
		for _, at := range chain {
			if target, ok := assigned[at]; ok {
				after = target
				break
			}
		}
		// A stop below the nearest assignment explains every agent under it
		// that runs no policy, so those are not named again.
		stopped := false
		for _, at := range chain {
			if _, ok := assigned[at]; ok || !judged {
				break
			}
			if stop, ok := stops[at]; ok && after != (ref{}) {
				stopped = true
				named := ref{stop.pointer.policy, stop.pointer.version}
				found.add(describe(named, in.versions[named]),
					"it holds no rule or does not exist, so the agents under it run no policy, and after the upgrade they would inherit "+describe(after, in.versions[after]), "at "+stop.String(),
					onLastRelease+"roll out the version those agents should run to that scope, then upgrade.")
			}
		}
		for _, g := range agents[s.id] {
			held := g.pointer
			if !held.set() {
				held = organizations[g.organization]
			}
			before, ok := enforced(held, "by agents of "+s.String())
			if !ok || !judged || before == after || (stopped && before == ref{}) {
				continue
			}
			found.add(s.String(), "agents in it run "+describe(before, in.versions[before])+", and its assignment after the upgrade would be "+describe(after, in.versions[after]), "agent "+g.id,
				onLastRelease+"roll out the version these agents should run to their environment or application (a rollout rewrites every agent of its scope), then upgrade.")
		}
	}
	if len(found.order) > 0 {
		return plan{refusals: found.refusals()}
	}
	return plan{assignments: assignments}
}

func describe(at ref, v version) string {
	switch {
	case at == ref{}:
		return "no policy"
	case v.name == "":
		return fmt.Sprintf("version %d of policy %s", at.version, at.policy)
	}
	return fmt.Sprintf("version %d of policy %q (%s)", at.version, v.name, at.policy)
}

// findings are refusals in the making: one for each subject and problem,
// with every place it was found.
type findings struct {
	order []string
	found map[string]*finding
}

type finding struct {
	refusal preflight.Refusal
	where   []string
}

func (f *findings) add(subject, problem, where, remedy string) {
	key := subject + "\x00" + problem
	if f.found == nil {
		f.found = map[string]*finding{}
	}
	if f.found[key] == nil {
		f.found[key] = &finding{refusal: preflight.Refusal{Subject: subject, Problem: problem, Remedy: remedy}}
		f.order = append(f.order, key)
	}
	if !slices.Contains(f.found[key].where, where) {
		f.found[key].where = append(f.found[key].where, where)
	}
}

// listed is how many places a refusal names before it counts the rest.
const listed = 5

func (f *findings) refusals() []preflight.Refusal {
	var out []preflight.Refusal
	for _, key := range f.order {
		found := f.found[key]
		where := found.where
		if len(where) > listed {
			where = append(slices.Clone(where[:listed]), fmt.Sprintf("%d more", len(found.where)-listed))
		}
		found.refusal.Problem += " (" + strings.Join(where, ", ") + ")"
		out = append(out, found.refusal)
	}
	return out
}

// Check reports the pointers Convert would refuse, and writes nothing.
func Check(ctx context.Context, db preflight.Reader) ([]preflight.Refusal, error) {
	in, err := read(ctx, db)
	if err != nil {
		return nil, err
	}
	return planConversion(in).refusals, nil
}

// Convert runs inside the migration's transaction, after its SQL has created
// policy_assignments and locked every table a pointer lives in. It writes the
// planned assignments, or refuses and so undoes the migration, and then drops
// the pointers and the rollout state of versions, which nothing reads again.
func Convert(ctx context.Context, tx *sql.Tx) error {
	in, err := read(ctx, tx)
	if err != nil {
		return err
	}
	planned := planConversion(in)
	if len(planned.refusals) > 0 {
		return preflight.Refused(planned.refusals)
	}
	// Revisions count an organization's assignments from the organization's
	// own down, in scope order.
	rank := map[string]int{"organization": 0, "application": 1, "environment": 2}
	slices.SortFunc(planned.assignments, func(a, b assignment) int {
		return cmp.Or(strings.Compare(a.scope.organization, b.scope.organization),
			cmp.Compare(rank[a.scope.kind], rank[b.scope.kind]), strings.Compare(a.scope.key(), b.scope.key()))
	})
	revisions := map[string]int{}
	for _, a := range planned.assignments {
		revisions[a.scope.organization]++
		var id [8]byte
		if _, err := rand.Read(id[:]); err != nil {
			return err
		}
		application, environment := a.scope.application, ""
		if a.scope.kind == "environment" {
			environment = a.scope.id
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO policy_assignments (id, organization_id, revision, scope_kind, scope_key, application_id, environment_id,
				policy_id, policy_version, canary_percent, created_at)
			VALUES ($1, $2, $3, $4, $5, NULLIF($6, ''), NULLIF($7, ''), $8, $9, 100, now())`,
			"pas_"+hex.EncodeToString(id[:]), a.scope.organization, revisions[a.scope.organization], a.scope.kind, a.scope.key(),
			application, environment, a.target.policy, a.target.version); err != nil {
			return fmt.Errorf("write a policy assignment: %w", err)
		}
	}
	for organization, revision := range revisions {
		if _, err := tx.ExecContext(ctx, `UPDATE organizations SET assignment_revision = $2 WHERE id = $1`, organization, revision); err != nil {
			return fmt.Errorf("count an organization's assignments: %w", err)
		}
	}
	if _, err := tx.ExecContext(ctx, retirePointers); err != nil {
		return fmt.Errorf("drop the policy pointers: %w", err)
	}
	return nil
}

// retirePointers drops what assignments replace. A replica of v0.4.0 that
// still runs then fails on the missing columns instead of writing pointers
// nothing reads.
const retirePointers = `
ALTER TABLE organizations DROP COLUMN policy_id, DROP COLUMN policy_version;
ALTER TABLE applications DROP COLUMN policy_id, DROP COLUMN policy_version;
ALTER TABLE environments DROP COLUMN policy_id, DROP COLUMN policy_version;
ALTER TABLE agents DROP COLUMN policy_id, DROP COLUMN policy_version;
ALTER TABLE policy_versions DROP COLUMN status, DROP COLUMN canary_percent, DROP COLUMN published_at;
`

func read(ctx context.Context, db preflight.Reader) (installation, error) {
	in := installation{versions: map[ref]version{}}
	scopes, err := db.QueryContext(ctx, `
		SELECT 'organization', o.id, o.id, '', COALESCE(o.policy_id, ''), COALESCE(o.policy_version, 0), 0
		FROM organizations o
		UNION ALL
		SELECT 'application', a.id, a.organization_id, a.id, COALESCE(a.policy_id, ''), COALESCE(a.policy_version, 0), 1
		FROM applications a WHERE a.deleted_at IS NULL
		UNION ALL
		SELECT 'environment', e.id, a.organization_id, a.id, COALESCE(e.policy_id, ''), COALESCE(e.policy_version, 0), 2
		FROM environments e JOIN applications a ON a.id = e.application_id WHERE a.deleted_at IS NULL
		ORDER BY 7, 2`)
	if err != nil {
		return installation{}, fmt.Errorf("read policy pointers: %w", err)
	}
	defer scopes.Close()
	for scopes.Next() {
		var s scope
		var rank int
		if err := scopes.Scan(&s.kind, &s.id, &s.organization, &s.application, &s.pointer.policy, &s.pointer.version, &rank); err != nil {
			return installation{}, fmt.Errorf("read policy pointers: %w", err)
		}
		in.scopes = append(in.scopes, s)
	}
	if err := scopes.Err(); err != nil {
		return installation{}, fmt.Errorf("read policy pointers: %w", err)
	}

	agents, err := db.QueryContext(ctx, `
		SELECT g.id, a.organization_id, g.application_id, g.environment_id, COALESCE(g.policy_id, ''), COALESCE(g.policy_version, 0)
		FROM agents g JOIN applications a ON a.id = g.application_id
		WHERE a.deleted_at IS NULL
		ORDER BY g.id`)
	if err != nil {
		return installation{}, fmt.Errorf("read agents' policy pointers: %w", err)
	}
	defer agents.Close()
	for agents.Next() {
		var g agent
		if err := agents.Scan(&g.id, &g.organization, &g.application, &g.environment, &g.pointer.policy, &g.pointer.version); err != nil {
			return installation{}, fmt.Errorf("read agents' policy pointers: %w", err)
		}
		in.agents = append(in.agents, g)
	}
	if err := agents.Err(); err != nil {
		return installation{}, fmt.Errorf("read agents' policy pointers: %w", err)
	}

	versions, err := db.QueryContext(ctx, `
		SELECT v.policy_id, v.version, p.name, p.organization_id, COALESCE(p.application_id, ''), p.archived_at IS NOT NULL,
			v.status, v.canary_percent, CASE WHEN jsonb_typeof(v.rules) = 'array' THEN jsonb_array_length(v.rules) ELSE 0 END
		FROM policy_versions v JOIN policies p ON p.id = v.policy_id`)
	if err != nil {
		return installation{}, fmt.Errorf("read policy versions: %w", err)
	}
	defer versions.Close()
	for versions.Next() {
		var at ref
		var v version
		if err := versions.Scan(&at.policy, &at.version, &v.name, &v.organization, &v.application, &v.archived, &v.status, &v.canary, &v.rules); err != nil {
			return installation{}, fmt.Errorf("read policy versions: %w", err)
		}
		in.versions[at] = v
	}
	if err := versions.Err(); err != nil {
		return installation{}, fmt.Errorf("read policy versions: %w", err)
	}
	return in, nil
}
