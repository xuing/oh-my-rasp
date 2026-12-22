package control

// AuditAction names what an audit entry records. The contract publishes the
// same list, so a client can put each action into words.
type AuditAction string

const (
	AuditLogin        AuditAction = "auth.login"
	AuditLogout       AuditAction = "auth.logout"
	AuditAccessDenied AuditAction = "access.denied"

	AuditUserCreate         AuditAction = "user.create"
	AuditUserUpdate         AuditAction = "user.update"
	AuditUserDelete         AuditAction = "user.delete"
	AuditUserPasswordReset  AuditAction = "user.password_reset"
	AuditUserPasswordChange AuditAction = "user.password_change"

	AuditApplicationCreate       AuditAction = "application.create"
	AuditApplicationUpdate       AuditAction = "application.update"
	AuditApplicationDelete       AuditAction = "application.delete"
	AuditApplicationSecretRotate AuditAction = "application.secret.rotate"

	AuditEnvironmentCreate AuditAction = "environment.create"
	AuditEnvironmentUpdate AuditAction = "environment.update"
	AuditEnvironmentDelete AuditAction = "environment.delete"

	AuditAgentUpdate AuditAction = "agent.update"
	AuditAgentDelete AuditAction = "agent.delete"

	AuditPolicyCreate           AuditAction = "policy.create"
	AuditPolicyUpdate           AuditAction = "policy.update"
	AuditPolicyVersionCreate    AuditAction = "policy.version.create"
	AuditPolicyAssignmentChange AuditAction = "policy.assignment.change"

	AuditSettingsUpdate AuditAction = "settings.update"

	AuditEventDelete  AuditAction = "event.recycle.delete"
	AuditEventRestore AuditAction = "event.recycle.restore"
	AuditEventPurge   AuditAction = "event.recycle.purge"

	AuditAlertRuleCreate AuditAction = "alert_rule.create"
	AuditAlertRuleUpdate AuditAction = "alert_rule.update"
	AuditAlertRuleDelete AuditAction = "alert_rule.delete"
	AuditAlertTargetTest AuditAction = "alert_target.test"

	AuditSystemSettingsUpdate AuditAction = "system_settings.update"
	AuditMaintenanceCleanup   AuditAction = "maintenance.cleanup"

	// The database migrations record these, in strings of their own.
	AuditPolicyAssignmentMigrate          AuditAction = "policy.assignment.migrate"
	AuditPolicyAssignmentMigrationSkipped AuditAction = "policy.assignment.migration_skipped"
	AuditSettingsMigrationSkipped         AuditAction = "settings.migration_skipped"
)

// AuditActions are the actions this version records, in the contract's order.
var AuditActions = []AuditAction{
	AuditLogin, AuditLogout, AuditAccessDenied,
	AuditUserCreate, AuditUserUpdate, AuditUserDelete, AuditUserPasswordReset, AuditUserPasswordChange,
	AuditApplicationCreate, AuditApplicationUpdate, AuditApplicationDelete, AuditApplicationSecretRotate,
	AuditEnvironmentCreate, AuditEnvironmentUpdate, AuditEnvironmentDelete,
	AuditAgentUpdate, AuditAgentDelete,
	AuditPolicyCreate, AuditPolicyUpdate, AuditPolicyVersionCreate, AuditPolicyAssignmentChange,
	AuditSettingsUpdate,
	AuditEventDelete, AuditEventRestore, AuditEventPurge,
	AuditAlertRuleCreate, AuditAlertRuleUpdate, AuditAlertRuleDelete, AuditAlertTargetTest,
	AuditSystemSettingsUpdate, AuditMaintenanceCleanup,
	AuditPolicyAssignmentMigrate, AuditPolicyAssignmentMigrationSkipped, AuditSettingsMigrationSkipped,
}
