/**
 * Console RBAC policy matrix aligned with api/internal/httpapi/rbac.go.
 * Verified automatically against the Go source by scripts/rbac-parity.ts.
 */
export type HumanRole = "admin" | "security_engineer" | "viewer";

export type AccessTab = "users" | "alerts" | "audit" | "system";

export const ALL_HUMAN_ROLES: readonly HumanRole[] = ["admin", "security_engineer", "viewer"];
export const PRIVILEGED_ROLES: readonly HumanRole[] = ["admin", "security_engineer"];
export const ADMIN_ONLY_ROLES: readonly HumanRole[] = ["admin"];

export interface AccessTabPolicy {
  roles: readonly HumanRole[];
  /** Backend HTTP endpoints queried on initial read of this tab. */
  readEndpoints: readonly string[];
  /** Backend HTTP endpoints invoked by write controls on this tab. */
  writeRoles: readonly HumanRole[];
  writeEndpoints: readonly string[];
}

export const ACCESS_TAB_POLICY: Record<AccessTab, AccessTabPolicy> = {
  users: {
    roles: ADMIN_ONLY_ROLES,
    readEndpoints: ["GET /users"],
    writeRoles: ADMIN_ONLY_ROLES,
    writeEndpoints: ["POST /users", "PUT /users/{userID}"]
  },
  alerts: {
    roles: ALL_HUMAN_ROLES,
    readEndpoints: ["GET /alert-rules", "GET /alert-deliveries"],
    writeRoles: PRIVILEGED_ROLES,
    writeEndpoints: ["POST /alert-rules", "PUT /alert-rules/{alertRuleID}"]
  },
  audit: {
    roles: ALL_HUMAN_ROLES,
    readEndpoints: ["GET /audit-logs"],
    writeRoles: [],
    writeEndpoints: []
  },
  system: {
    roles: ALL_HUMAN_ROLES,
    readEndpoints: ["GET /system/version", "GET /system/edition"],
    writeRoles: PRIVILEGED_ROLES,
    writeEndpoints: ["POST /maintenance/cleanup"]
  }
};

export const ROUTE_ROLES: Record<string, readonly HumanRole[]> = {
  "/": ALL_HUMAN_ROLES,
  "/threats": ALL_HUMAN_ROLES,
  "/applications": ALL_HUMAN_ROLES,
  "/instances": ALL_HUMAN_ROLES,
  "/policies": ALL_HUMAN_ROLES,
  "/protection": ALL_HUMAN_ROLES,
  "/software": ALL_HUMAN_ROLES,
  "/observability": ALL_HUMAN_ROLES,
  "/access": ALL_HUMAN_ROLES
};

function matchesAnyRole(userRoles: readonly string[] | undefined, allowed: readonly HumanRole[]): boolean {
  if (!userRoles || userRoles.length === 0) return false;
  const owned = new Set(userRoles);
  return allowed.some((r) => owned.has(r));
}

export function canAccessRoute(path: string, userRoles: readonly string[] | undefined): boolean {
  const allowed = ROUTE_ROLES[path];
  return allowed ? matchesAnyRole(userRoles, allowed) : true;
}

export function canViewAccessTab(tab: AccessTab, userRoles: readonly string[] | undefined): boolean {
  return matchesAnyRole(userRoles, ACCESS_TAB_POLICY[tab].roles);
}

export function canWriteAccessTab(tab: AccessTab, userRoles: readonly string[] | undefined): boolean {
  return matchesAnyRole(userRoles, ACCESS_TAB_POLICY[tab].writeRoles);
}

export function visibleAccessTabs(userRoles: readonly string[] | undefined): AccessTab[] {
  const ordered: AccessTab[] = ["users", "alerts", "audit", "system"];
  return ordered.filter((tab) => canViewAccessTab(tab, userRoles));
}

export function defaultAccessTab(userRoles: readonly string[] | undefined): AccessTab {
  if (canViewAccessTab("users", userRoles)) return "users";
  return "alerts";
}
