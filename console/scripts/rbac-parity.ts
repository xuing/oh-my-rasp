/**
 * Zero-browser RBAC & route parity test (run: `npm run test:rbac`).
 *
 * Parses the backend permission matrix in api/internal/httpapi/rbac.go and the
 * mounted route permissions in api/internal/httpapi/server.go, then verifies
 * that Console route/tab/action permissions in src/lib/rbac.ts never grant
 * access to an endpoint that the API would reject with 403 and never hide a
 * read tab that a role is allowed to inspect.
 */
import { readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  ACCESS_TAB_POLICY,
  ALL_HUMAN_ROLES,
  ROUTE_ROLES,
  canAccessRoute,
  canViewAccessTab,
  canWriteAccessTab,
  defaultAccessTab,
  visibleAccessTabs,
  type AccessTab,
  type HumanRole
} from "../src/lib/rbac.ts";

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(here, "..", "..");
const rbacGoPath = join(repoRoot, "api", "internal", "httpapi", "rbac.go");
const serverGoPath = join(repoRoot, "api", "internal", "httpapi", "server.go");

const ROLE_MAP: Record<string, HumanRole> = {
  "control.RoleAdmin": "admin",
  "control.RoleSecurityEngineer": "security_engineer",
  "control.RoleViewer": "viewer"
};

function parseBackendPermissionMatrix(src: string): Map<string, Set<HumanRole>> {
  const matrix = new Map<string, Set<HumanRole>>();
  const blockMatch = /var\s+permissionMatrix\s*=\s*map\[permission\]\[\]control\.Role\{([\s\S]*?)\n\}/.exec(src);
  if (!blockMatch) {
    throw new Error(`Could not locate permissionMatrix in ${rbacGoPath}`);
  }
  const lineRe = /^\s*(permission\w+)\s*:\s*(.+?),?\s*$/;
  for (const line of blockMatch[1].split("\n")) {
    const m = lineRe.exec(line);
    if (!m) continue;
    const permName = m[1];
    const rhs = m[2].trim();
    if (rhs.startsWith("allHumanRoles()")) {
      matrix.set(permName, new Set(ALL_HUMAN_ROLES));
      continue;
    }
    const roles = new Set<HumanRole>();
    for (const [goConst, role] of Object.entries(ROLE_MAP)) {
      if (rhs.includes(goConst)) roles.add(role);
    }
    matrix.set(permName, roles);
  }
  return matrix;
}

function parseBackendRoutePermissions(src: string): Map<string, string> {
  const routes = new Map<string, string>();
  const re = /private\.With\(s\.requirePermission\((permission\w+)\)\)\.(Get|Post|Put|Delete|Patch)\("([^"]+)"/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(src))) {
    const perm = m[1];
    const method = m[2].toUpperCase();
    const path = m[3];
    routes.set(`${method} ${path}`, perm);
  }
  return routes;
}

const backendPermissions = parseBackendPermissionMatrix(readFileSync(rbacGoPath, "utf8"));
const backendRoutes = parseBackendRoutePermissions(readFileSync(serverGoPath, "utf8"));

const failures: string[] = [];
function assert(cond: boolean, message: string) {
  if (!cond) failures.push(message);
}

assert(backendPermissions.size >= 15, `Expected >= 15 backend permissions, parsed ${backendPermissions.size}`);
assert(backendRoutes.size >= 30, `Expected >= 30 backend private routes, parsed ${backendRoutes.size}`);

// 1. Every /access tab's read and write roles must match backend rbac.go exactly.
for (const [tab, policy] of Object.entries(ACCESS_TAB_POLICY) as [AccessTab, (typeof ACCESS_TAB_POLICY)[AccessTab]][]) {
  for (const endpoint of policy.readEndpoints) {
    const perm = backendRoutes.get(endpoint);
    assert(Boolean(perm), `Tab "${tab}" references unknown backend read endpoint: ${endpoint}`);
    if (!perm) continue;
    const allowedByApi = backendPermissions.get(perm);
    assert(Boolean(allowedByApi), `Missing backend permission definition for ${perm}`);
    if (!allowedByApi) continue;

    for (const role of policy.roles) {
      assert(
        allowedByApi.has(role),
        `RBAC drift (403 risk): Console allows "${role}" to view /access tab "${tab}", which calls ${endpoint} (${perm}), but API forbids "${role}"`
      );
    }
    for (const role of allowedByApi) {
      assert(
        policy.roles.includes(role),
        `RBAC drift (over-restricted): API allows "${role}" to read ${endpoint} (${perm}), but Console hides /access tab "${tab}" from "${role}"`
      );
    }
  }

  for (const endpoint of policy.writeEndpoints) {
    const perm = backendRoutes.get(endpoint);
    assert(Boolean(perm), `Tab "${tab}" references unknown backend write endpoint: ${endpoint}`);
    if (!perm) continue;
    const allowedByApi = backendPermissions.get(perm);
    if (!allowedByApi) continue;

    for (const role of policy.writeRoles) {
      assert(
        allowedByApi.has(role),
        `RBAC drift (403 risk): Console exposes write controls on "${tab}" to "${role}" for ${endpoint} (${perm}), but API forbids "${role}"`
      );
    }
    for (const role of allowedByApi) {
      assert(
        policy.writeRoles.includes(role),
        `RBAC drift (missing write control): API allows "${role}" on ${endpoint} (${perm}), but Console hides write controls on "${tab}"`
      );
    }
  }
}

// 2. Verify concrete role expectations on /access and routes.
assert(canAccessRoute("/access", ["viewer"]), "viewer must be allowed to navigate to /access");
assert(canAccessRoute("/access", ["security_engineer"]), "security_engineer must be allowed to navigate to /access");
assert(canAccessRoute("/access", ["admin"]), "admin must be allowed to navigate to /access");

assert(defaultAccessTab(["viewer"]) === "alerts", `viewer default /access tab must be "alerts", got "${defaultAccessTab(["viewer"])}"`);
assert(
  defaultAccessTab(["security_engineer"]) === "alerts",
  `security_engineer default /access tab must be "alerts", got "${defaultAccessTab(["security_engineer"])}"`
);
assert(defaultAccessTab(["admin"]) === "users", `admin default /access tab must be "users", got "${defaultAccessTab(["admin"])}"`);

assert(!canViewAccessTab("users", ["viewer"]), "viewer must NOT see Operators (users) tab");
assert(!canViewAccessTab("users", ["security_engineer"]), "security_engineer must NOT see Operators (users) tab");
assert(canViewAccessTab("users", ["admin"]), "admin must see Operators (users) tab");

assert(visibleAccessTabs(["viewer"]).join(",") === "alerts,audit,system", `unexpected viewer tabs: ${visibleAccessTabs(["viewer"]).join(",")}`);
assert(
  visibleAccessTabs(["security_engineer"]).join(",") === "alerts,audit,system",
  `unexpected security_engineer tabs: ${visibleAccessTabs(["security_engineer"]).join(",")}`
);
assert(
  visibleAccessTabs(["admin"]).join(",") === "users,alerts,audit,system",
  `unexpected admin tabs: ${visibleAccessTabs(["admin"]).join(",")}`
);

assert(!canWriteAccessTab("alerts", ["viewer"]), "viewer must NOT see AlertRuleForm");
assert(!canWriteAccessTab("system", ["viewer"]), "viewer must NOT see MaintenanceCleanup");
assert(canWriteAccessTab("alerts", ["security_engineer"]), "security_engineer must see AlertRuleForm");
assert(canWriteAccessTab("system", ["security_engineer"]), "security_engineer must see MaintenanceCleanup");

// 3. Ensure router.tsx and shell.tsx do not reintroduce adminOnly / admin: true on /access.
const routerSrc = readFileSync(join(here, "..", "src", "router.tsx"), "utf8");
const shellSrc = readFileSync(join(here, "..", "src", "components", "shell.tsx"), "utf8");
assert(
  !/route\(\s*"\/access"[^)]*,\s*true\s*\)/.test(routerSrc),
  "router.tsx must not guard /access with adminOnly=true (viewers can read Alerts/Audit/System)"
);
assert(
  !/to:\s*"\/access"[^}]*admin:\s*true/.test(shellSrc),
  "shell.tsx must not hide /access navigation item behind admin: true"
);

if (failures.length > 0) {
  console.error(`RBAC parity FAILED (${failures.length} issue(s)):`);
  for (const f of failures) console.error("  - " + f);
  process.exit(1);
}

console.log(
  `RBAC parity OK — ${Object.keys(ROUTE_ROLES).length} routes, ${Object.keys(ACCESS_TAB_POLICY).length} /access tabs verified against ${backendPermissions.size} backend permissions & ${backendRoutes.size} private routes.`
);
