package httpapi

import (
	"slices"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/plan"
)

type permission string

const (
	permissionReadUsers           permission = "users:read"
	permissionManageUsers         permission = "users:manage"
	permissionReadApplications    permission = "applications:read"
	permissionManageApplications  permission = "applications:manage"
	permissionReadAgents          permission = "agents:read"
	permissionManageAgents        permission = "agents:manage"
	permissionReadPolicies        permission = "policies:read"
	permissionManagePolicies      permission = "policies:manage"
	permissionEvaluatePolicies    permission = "policies:evaluate"
	permissionReadEvents          permission = "events:read"
	permissionManageEvents        permission = "events:manage"
	permissionReadAnalytics       permission = "analytics:read"
	permissionReadSettings        permission = "settings:read"
	permissionManageSettings      permission = "settings:manage"
	permissionReadAlertRules      permission = "alert_rules:read"
	permissionManageAlertRules    permission = "alert_rules:manage"
	permissionReadAlertDeliveries permission = "alert_deliveries:read"
	permissionReadAuditLogs       permission = "audit_logs:read"
	permissionManageSystem        permission = "system:manage"
)

// permissions lists every permission in the order GET /me reports them.
var permissions = []permission{
	permissionReadUsers,
	permissionManageUsers,
	permissionReadApplications,
	permissionManageApplications,
	permissionReadAgents,
	permissionManageAgents,
	permissionReadPolicies,
	permissionManagePolicies,
	permissionEvaluatePolicies,
	permissionReadEvents,
	permissionManageEvents,
	permissionReadAnalytics,
	permissionReadSettings,
	permissionManageSettings,
	permissionReadAlertRules,
	permissionManageAlertRules,
	permissionReadAlertDeliveries,
	permissionReadAuditLogs,
	permissionManageSystem,
}

var permissionMatrix = map[permission][]control.Role{
	permissionReadUsers:           {control.RoleAdmin},
	permissionManageUsers:         {control.RoleAdmin},
	permissionReadApplications:    allHumanRoles(),
	permissionManageApplications:  {control.RoleAdmin, control.RoleSecurityEngineer},
	permissionReadAgents:          allHumanRoles(),
	permissionManageAgents:        {control.RoleAdmin, control.RoleSecurityEngineer},
	permissionReadPolicies:        allHumanRoles(),
	permissionManagePolicies:      {control.RoleAdmin, control.RoleSecurityEngineer},
	permissionEvaluatePolicies:    {control.RoleAdmin, control.RoleSecurityEngineer},
	permissionReadEvents:          allHumanRoles(),
	permissionManageEvents:        control.EventManagerRoles,
	permissionReadAnalytics:       allHumanRoles(),
	permissionReadSettings:        allHumanRoles(),
	permissionManageSettings:      {control.RoleAdmin, control.RoleSecurityEngineer},
	permissionReadAlertRules:      allHumanRoles(),
	permissionManageAlertRules:    {control.RoleAdmin, control.RoleSecurityEngineer},
	permissionReadAlertDeliveries: allHumanRoles(),
	permissionReadAuditLogs:       {control.RoleAdmin},
	permissionManageSystem:        {control.RoleAdmin},
}

func allHumanRoles() []control.Role {
	return []control.Role{control.RoleAdmin, control.RoleSecurityEngineer, control.RoleViewer}
}

// holds reports whether a signed-in user may call an operation that needs
// capability: any of them may call a Session operation.
func holds(user control.User, capability plan.Capability) bool {
	return capability == plan.Session || userHasPermission(user, permission(capability))
}

func userHasPermission(user control.User, want permission) bool {
	allowedRoles, ok := permissionMatrix[want]
	if !ok {
		return false
	}
	for _, role := range user.Roles {
		if slices.Contains(allowedRoles, role) {
			return true
		}
	}
	return false
}
