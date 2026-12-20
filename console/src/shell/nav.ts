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
import type { Capability } from "@/api/gen/types.gen";
import { requireCapability } from "@/api/me";
import type { Catalog } from "@/i18n/catalog";

type Label = (t: Catalog) => string;
type Page<P extends string> = { to: P; label: Label; icon: LucideIcon; capability: Capability };

/**
 * Every page, with the capability its main read needs (the one the API's operation registry requires). It is the one
 * home of that fact: navigation shows a page only to callers who have it, and the page's route answers not found to
 * the rest, the way the API answers a read outside the caller's reach.
 */
export const appPages = [
  { to: "/apps/$appId/overview", label: (t) => t.nav.overview, icon: LayoutDashboard, capability: "analytics:read" },
  { to: "/apps/$appId/threats", label: (t) => t.nav.threats, icon: ShieldAlert, capability: "events:read" },
  { to: "/apps/$appId/instances", label: (t) => t.nav.instances, icon: Server, capability: "agents:read" },
  { to: "/apps/$appId/protection", label: (t) => t.nav.protection, icon: ShieldCheck, capability: "settings:read" },
  { to: "/apps/$appId/software", label: (t) => t.nav.software, icon: Package, capability: "events:read" },
  { to: "/apps/$appId/observability", label: (t) => t.nav.observability, icon: Gauge, capability: "analytics:read" },
  { to: "/apps/$appId/settings", label: (t) => t.nav.appSettings, icon: Settings2, capability: "applications:read" },
] as const satisfies readonly Page<`/apps/$appId/${string}`>[];

export type AppPagePath = (typeof appPages)[number]["to"];

export const installationPages = [
  { to: "/policies", label: (t) => t.nav.policies, icon: FileCode2, capability: "policies:read" },
  { to: "/alerts", label: (t) => t.nav.alerts, icon: Bell, capability: "alert_rules:read" },
  { to: "/applications", label: (t) => t.nav.applications, icon: Boxes, capability: "applications:read" },
] as const satisfies readonly Page<string>[];

export const adminPages = [
  { to: "/admin/users", label: (t) => t.nav.users, icon: Users, capability: "users:read" },
  { to: "/admin/audit", label: (t) => t.nav.audit, icon: History, capability: "audit_logs:read" },
  { to: "/admin/system", label: (t) => t.nav.system, icon: SlidersHorizontal, capability: "system:manage" },
] as const satisfies readonly Page<`/admin/${string}`>[];

type InstallationPagePath = (typeof installationPages)[number]["to"] | (typeof adminPages)[number]["to"];
export type PagePath = AppPagePath | InstallationPagePath;

// Built from the same lists PagePath is, so every path has its entry.
const capabilityOf = Object.fromEntries([...appPages, ...installationPages, ...adminPages].map((page) => [page.to, page.capability])) as Record<
  PagePath,
  Capability
>;

/** The pages of a list the caller may open. */
export const visiblePages = <P extends { capability: Capability }>(pages: readonly P[], can: (capability: Capability) => boolean) =>
  pages.filter((page) => can(page.capability));

/** Where an application opens for a caller: the first of its pages they may see. Every way into an application uses it. */
export const firstAppPage = (capabilities: readonly Capability[]): AppPagePath =>
  appPages.find((page) => capabilities.includes(page.capability))?.to ?? "/apps/$appId/overview";

/** A route's guard: the page reads as not found to a caller without its capability. */
export const requirePage = (queryClient: QueryClient, path: PagePath) => requireCapability(queryClient, capabilityOf[path]);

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
