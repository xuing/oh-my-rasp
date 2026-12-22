package httpapi

import (
	"context"

	"github.com/ohmyrasp/control-plane/internal/control"
)

// alertRule authorizes a read of an alert rule by id: one an application owns
// is visible to users of that application, an installation-wide one to every
// user, read-only. Changes go through owned, which needs the owning
// application, or access to every application for an installation-wide rule.
func alertRule[R any](id func(R) string) scopeRule {
	return typedRule("alert_rule", func(ctx context.Context, a *access, request R) error {
		if a.scope.IsAll() {
			return nil
		}
		return a.visibleAlertRule(ctx, id(request))
	})
}

func (a *access) visibleAlertRule(ctx context.Context, alertRuleID string) error {
	owners, err := a.owners(ctx, control.ResourceAlertRule, []string{alertRuleID})
	if err != nil {
		return err
	}
	if owner, ok := owners[alertRuleID]; !ok || owner != "" && !a.scope.Allows(owner) {
		return errOutOfScope
	}
	return nil
}
