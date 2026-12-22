package legacypolicy

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// The installation every case starts from: one organization, application app
// with environments prod and staging, and policies whose versions are named
// by what state v0.4.0 left them in.
func base() installation {
	return installation{
		scopes: []scope{
			{kind: "organization", id: "org", organization: "org"},
			{kind: "application", id: "app", organization: "org", application: "app"},
			{kind: "environment", id: "prod", organization: "org", application: "app"},
			{kind: "environment", id: "staging", organization: "org", application: "app"},
		},
		versions: map[ref]version{
			{"pol", 1}:      {name: "Baseline", organization: "org", status: "active", canary: 100, rules: 2},
			{"pol", 2}:      {name: "Baseline", organization: "org", status: "canary", canary: 25, rules: 3},
			{"pol", 3}:      {name: "Baseline", organization: "org", status: "rolled_back", canary: 100, rules: 3},
			{"strict", 1}:   {name: "Strict", organization: "org", status: "active", canary: 100, rules: 5},
			{"empty", 1}:    {name: "Empty", organization: "org", status: "active", canary: 100, rules: 0},
			{"archived", 1}: {name: "Archived", organization: "org", archived: true, status: "active", canary: 100, rules: 1},
			{"other", 1}:    {name: "Other application's", organization: "org", application: "other", status: "active", canary: 100, rules: 1},
		},
	}
}

// point sets the pointer of the scope with the id.
func point(in *installation, id string, policy string, version int) {
	for i := range in.scopes {
		if in.scopes[i].id == id {
			in.scopes[i].pointer = pointer{policy, version}
		}
	}
}

func agentOf(environment string, policy string, version int) agent {
	return agent{id: "agt_" + environment, organization: "org", application: "app", environment: environment, pointer: pointer{policy, version}}
}

func TestPointersConvertOnlyWhereEveryAgentKeepsWhatItEnforced(t *testing.T) {
	for _, tc := range []struct {
		name  string
		build func(in *installation)
		// want is the assignments as "scope policy@version", or refused is
		// what each refusal must name.
		want    []string
		refused []string
	}{
		{name: "no pointers", build: func(*installation) {}},
		{
			name: "a full rollout to the organization, which its agents hold",
			build: func(in *installation) {
				point(in, "org", "pol", 1)
				in.agents = []agent{agentOf("prod", "pol", 1), agentOf("staging", "", 0)}
			},
			want: []string{"organization pol@1"},
		},
		{
			name: "full rollouts at every level",
			build: func(in *installation) {
				point(in, "org", "pol", 1)
				point(in, "app", "strict", 1)
				point(in, "staging", "pol", 1)
				in.agents = []agent{agentOf("prod", "strict", 1), agentOf("staging", "pol", 1)}
			},
			want: []string{"organization pol@1", "application:app strict@1", "environment:staging pol@1"},
		},
		{
			name: "a canary below 100%",
			build: func(in *installation) {
				point(in, "app", "pol", 2)
				in.agents = []agent{agentOf("prod", "pol", 2)}
			},
			refused: []string{`version 2 of policy "Baseline" (pol)|canary at 25%|at application app|by agents of environment prod`},
		},
		{
			name: "a canary only agents still hold",
			build: func(in *installation) {
				point(in, "org", "pol", 1)
				in.agents = []agent{agentOf("prod", "pol", 2)}
			},
			refused: []string{`version 2 of policy "Baseline" (pol)|canary at 25%|by agents of environment prod`},
		},
		{
			name: "a version that was rolled back and is still assigned",
			build: func(in *installation) {
				point(in, "org", "pol", 3)
			},
			refused: []string{`version 3 of policy "Baseline" (pol)|rolled_back|at organization org`},
		},
		{
			name: "agents that hold another version than their scope's",
			build: func(in *installation) {
				// v0.4.0 rolled the application out after the environment,
				// which rewrote the environment's agents and not its pointer.
				point(in, "prod", "pol", 1)
				point(in, "app", "strict", 1)
				in.agents = []agent{agentOf("prod", "strict", 1), agentOf("staging", "strict", 1)}
			},
			refused: []string{`environment prod|run version 1 of policy "Strict" (strict)|would be version 1 of policy "Baseline" (pol)|agent agt_prod`},
		},
		{
			name: "an agent without a pointer under an assigned application runs the organization's",
			build: func(in *installation) {
				point(in, "app", "strict", 1)
				in.agents = []agent{agentOf("prod", "", 0)}
			},
			refused: []string{`environment prod|run no policy|would be version 1 of policy "Strict" (strict)`},
		},
		{
			name: "a pointer to a version that does not exist, with nothing above it",
			build: func(in *installation) {
				point(in, "prod", "pol", 9)
				in.agents = []agent{agentOf("prod", "pol", 9)}
			},
		},
		{
			name: "a pointer to a version without rules hid the organization's policy",
			build: func(in *installation) {
				point(in, "org", "pol", 1)
				point(in, "app", "empty", 1)
				in.agents = []agent{agentOf("prod", "empty", 1)}
			},
			refused: []string{`version 1 of policy "Empty" (empty)|would inherit version 1 of policy "Baseline" (pol)|at application app`},
		},
		{
			name: "a half-set pointer, which v0.4.0 read as none",
			build: func(in *installation) {
				point(in, "org", "pol", 1)
				point(in, "app", "strict", 0)
				point(in, "prod", "", 4)
				in.agents = []agent{agentOf("prod", "pol", 1)}
			},
			want: []string{"organization pol@1"},
		},
		{
			name: "an archived policy that is still enforced",
			build: func(in *installation) {
				point(in, "org", "archived", 1)
			},
			refused: []string{`version 1 of policy "Archived" (archived)|is archived|at organization org`},
		},
		{
			name: "a policy of another application",
			build: func(in *installation) {
				point(in, "prod", "other", 1)
			},
			refused: []string{`version 1 of policy "Other application's" (other)|belongs to application other|at environment prod`},
		},
		{
			name: "a pointer to a version below 1",
			build: func(in *installation) {
				in.agents = []agent{agentOf("prod", "pol", -1)}
			},
			refused: []string{`version -1 of policy pol|no release wrote`},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := base()
			tc.build(&in)
			planned := planConversion(in)
			var got []string
			for _, a := range planned.assignments {
				got = append(got, fmt.Sprintf("%s %s@%d", a.scope.key(), a.target.policy, a.target.version))
			}
			if len(tc.refused) > 0 {
				tc.want = nil // a refused conversion writes nothing
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("assignments %q, want %q", got, tc.want)
			}
			if len(planned.refusals) != len(tc.refused) {
				t.Fatalf("%d refusals, want %d: %+v", len(planned.refusals), len(tc.refused), planned.refusals)
			}
			for i, facts := range tc.refused {
				refusal := planned.refusals[i]
				text := refusal.Subject + ": " + refusal.Problem
				for _, fact := range strings.Split(facts, "|") {
					if !strings.Contains(text, fact) {
						t.Errorf("refusal %d does not name %q: %s", i, fact, text)
					}
				}
				if !strings.Contains(refusal.Remedy, "On release v0.4.0") {
					t.Errorf("refusal %d does not say what to do: %q", i, refusal.Remedy)
				}
			}
		})
	}
}

// A refusal that names thousands of agents names a few and counts the rest.
func TestARefusalCountsThePlacesItDoesNotList(t *testing.T) {
	in := base()
	point(&in, "prod", "pol", 1)
	point(&in, "app", "strict", 1)
	for i := range 40 {
		g := agentOf("prod", "strict", 1)
		g.id = fmt.Sprintf("agt_%02d", i)
		in.agents = append(in.agents, g)
	}
	planned := planConversion(in)
	if len(planned.refusals) != 1 || !strings.Contains(planned.refusals[0].Problem, "agent agt_04, 35 more)") {
		t.Fatalf("refusals: %+v", planned.refusals)
	}
}
