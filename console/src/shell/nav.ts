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
import type { Capability } from "@/api/gen/types.gen";
import type { Catalog } from "@/i18n/catalog";

type Label = (t: Catalog) => string;

export const appPages = [
  { to: "/apps/$appId/overview", label: (t) => t.nav.overview, icon: LayoutDashboard },
  { to: "/apps/$appId/threats", label: (t) => t.nav.threats, icon: ShieldAlert },
  { to: "/apps/$appId/instances", label: (t) => t.nav.instances, icon: Server },
  { to: "/apps/$appId/protection", label: (t) => t.nav.protection, icon: ShieldCheck },
  { to: "/apps/$appId/software", label: (t) => t.nav.software, icon: Package },
  { to: "/apps/$appId/observability", label: (t) => t.nav.observability, icon: Gauge },
  { to: "/apps/$appId/settings", label: (t) => t.nav.appSettings, icon: Settings2 },
] as const satisfies readonly { to: `/apps/$appId/${string}`; label: Label; icon: LucideIcon }[];

export type AppPagePath = (typeof appPages)[number]["to"];

type OrgPage = {
  to: "/policies" | "/alerts" | "/applications" | "/admin/users" | "/admin/audit" | "/admin/system";
  label: Label;
  icon: LucideIcon;
  capability?: Capability;
};

export const organizationPages: readonly OrgPage[] = [
  { to: "/policies", label: (t) => t.nav.policies, icon: FileCode2 },
  { to: "/alerts", label: (t) => t.nav.alerts, icon: Bell },
  { to: "/applications", label: (t) => t.nav.applications, icon: Boxes },
];

export const adminPages: readonly OrgPage[] = [
  { to: "/admin/users", label: (t) => t.nav.users, icon: Users, capability: "users:read" },
  { to: "/admin/audit", label: (t) => t.nav.audit, icon: History, capability: "audit_logs:read" },
  { to: "/admin/system", label: (t) => t.nav.system, icon: SlidersHorizontal, capability: "system:manage" },
];

/** Paths of the previous console, each sent once to its new home. */
export const legacyPaths: Record<string, { app: AppPagePath } | { org: OrgPage["to"] }> = {
  overview: { app: "/apps/$appId/overview" },
  threats: { app: "/apps/$appId/threats" },
  instances: { app: "/apps/$appId/instances" },
  protection: { app: "/apps/$appId/protection" },
  software: { app: "/apps/$appId/software" },
  observability: { app: "/apps/$appId/observability" },
  access: { org: "/admin/users" },
};
