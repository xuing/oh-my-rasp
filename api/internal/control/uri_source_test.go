package control

import (
	"context"
	"errors"
	"github.com/ohmyrasp/control-plane/internal/declarative"
	"strings"
	"testing"
	"time"
)

func TestUnverifiedContainerSourceCannotChangeAnAssignment(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore(time.Now)
	p, err := s.CreatePolicy(ctx, "usr_admin", PolicySet{Name: "reports"})
	if err != nil {
		t.Fatal(err)
	}
	r := Rule{ID: "report", Name: "Reports", Type: "declarative", Hook: "request", Action: "block", Severity: "high",
		When: []declarative.Predicate{{Field: "request.uri", Op: "equals", Value: "/reports/review-only"}}}
	for _, source := range []string{"", "container", "wrapper"} {
		r.URISource = source
		p, err = s.AddPolicyVersion(ctx, "usr_admin", p.ID, []Rule{r})
		if err != nil {
			t.Fatal(err)
		}
	}
	roll := func(v int) error {
		_, err := s.RolloutPolicy(ctx, "usr_admin", p.ID, PolicyRollout{Version: v, CanaryPercent: 100})
		return err
	}
	if err := roll(1); err != nil {
		t.Fatal(err)
	}
	if err := roll(2); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "report") {
		t.Fatalf("unsupported rollout: %v", err)
	}
	if s.policies[p.ID].Active.Version != 1 {
		t.Fatal("refused rollout changed the active version")
	}
	if err := roll(3); err != nil {
		t.Fatal(err)
	}
	if _, err = s.RollbackPolicy(ctx, "usr_admin", p.ID); !errors.Is(err, ErrInvalid) {
		t.Fatalf("unsupported rollback: %v", err)
	}
	if s.policies[p.ID].Active.Version != 3 {
		t.Fatal("refused rollback changed the active version")
	}
	r.URISource = "other"
	if s.ValidateRules(ctx, []Rule{r}).Valid {
		t.Fatal("unknown source accepted")
	}
}
