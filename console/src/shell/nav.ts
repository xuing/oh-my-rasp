import {
  Bell,
  Boxes,
  FileCode2,
  Gauge,
  History,
  LayoutDashboard,
  Package,
  Server,
  Settings2,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  Users,
  type LucideIcon,
} from "lucide-react";
import type { QueryClient } from "@tanstack/react-query";
import type { OperationId } from "@/api/gen/capabilities.gen";
import { type May, requireOperation } from "@/api/me";
import type { Catalog } from "@/i18n/catalog";

type Label = (t: Catalog) => string;
type Page<P extends string> = { to: P; label: Label; icon: LucideIcon; operation: OperationId };

/**
 * Every page, with the operation it is for. Navigation shows a page only to callers who may call it, and the page's
 * route answers not found to the rest, the way the API answers a read outside the caller's reach.
 */
export const appPages = [
  { to: "/apps/$appId/overview", label: (t) => t.nav.overview, icon: LayoutDashboard, operation: "getOverviewAnalytics" },
  { to: "/apps/$appId/threats", label: (t) => t.nav.threats, icon: ShieldAlert, operation: "listEvents" },
  { to: "/apps/$appId/instances", label: (t) => t.nav.instances, icon: Server, operation: "listAgents" },
  { to: "/apps/$appId/protection", label: (t) => t.nav.protection, icon: ShieldCheck, operation: "getApplicationSettings" },
  { to: "/apps/$appId/software", label: (t) => t.nav.software, icon: Package, operation: "listDependencies" },
  { to: "/apps/$appId/observability", label: (t) => t.nav.observability, icon: Gauge, operation: "getObservabilityAnalytics" },
  { to: "/apps/$appId/settings", label: (t) => t.nav.appSettings, icon: Settings2, operation: "getApplication" },
] as const satisfies readonly Page<`/apps/$appId/${string}`>[];

export type AppPagePath = (typeof appPages)[number]["to"];

export const installationPages = [
  { to: "/policies", label: (t) => t.nav.policies, icon: FileCode2, operation: "listPolicies" },
  { to: "/alerts", label: (t) => t.nav.alerts, icon: Bell, operation: "listAlertRules" },
  { to: "/applications", label: (t) => t.nav.applications, icon: Boxes, operation: "listApplications" },
] as const satisfies readonly Page<string>[];

export const adminPages = [
  { to: "/admin/users", label: (t) => t.nav.users, icon: Users, operation: "listUsers" },
  { to: "/admin/audit", label: (t) => t.nav.audit, icon: History, operation: "listAuditLogs" },
  { to: "/admin/system", label: (t) => t.nav.system, icon: SlidersHorizontal, operation: "updateSystemSettings" },
] as const satisfies readonly Page<`/admin/${string}`>[];

type InstallationPagePath = (typeof installationPages)[number]["to"] | (typeof adminPages)[number]["to"];
export type PagePath = AppPagePath | InstallationPagePath;

// Built from the same lists PagePath is, so every path has its entry.
const operationOf = Object.fromEntries([...appPages, ...installationPages, ...adminPages].map((page) => [page.to, page.operation])) as Record<
  PagePath,
  OperationId
>;

/** The pages of a list the caller may open. */
export const visiblePages = <P extends { operation: OperationId }>(pages: readonly P[], may: May) => pages.filter((page) => may(page.operation));

/** Where an application opens for a caller: the first of its pages they may see. Every way into an application uses it. */
export const firstAppPage = (may: May): AppPagePath => appPages.find((page) => may(page.operation))?.to ?? "/apps/$appId/overview";

/** A route's guard: the page reads as not found to a caller who may not call its operation. */
export const requirePage = (queryClient: QueryClient, path: PagePath) => requireOperation(queryClient, operationOf[path]);

/** Paths of the previous console, each sent once to its new home. */
export const legacyPaths: Record<string, { app: AppPagePath } | { org: InstallationPagePath }> = {
  overview: { app: "/apps/$appId/overview" },
  threats: { app: "/apps/$appId/threats" },
  instances: { app: "/apps/$appId/instances" },
  protection: { app: "/apps/$appId/protection" },
  software: { app: "/apps/$appId/software" },
  observability: { app: "/apps/$appId/observability" },
  access: { org: "/admin/users" },
};
