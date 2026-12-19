import { en as t } from "../src/i18n/en";

/**
 * Every page the console promises, written out here rather than read from the shell's navigation table, so a page
 * dropped from that table (and so from the sidebar) fails the suite instead of shrinking it.
 */
export const pagePaths = [
  "/apps/$appId/overview",
  "/apps/$appId/threats",
  "/apps/$appId/instances",
  "/apps/$appId/protection",
  "/apps/$appId/software",
  "/apps/$appId/observability",
  "/apps/$appId/settings",
  "/policies",
  "/alerts",
  "/applications",
  "/admin/users",
  "/admin/audit",
  "/admin/system",
] as const;

const headings: Record<(typeof pagePaths)[number], string> = {
  "/apps/$appId/overview": t.nav.overview,
  "/apps/$appId/threats": t.nav.threats,
  "/apps/$appId/instances": t.nav.instances,
  "/apps/$appId/protection": t.nav.protection,
  "/apps/$appId/software": t.nav.software,
  "/apps/$appId/observability": t.nav.observability,
  "/apps/$appId/settings": t.nav.appSettings,
  "/policies": t.nav.policies,
  "/alerts": t.nav.alerts,
  "/applications": t.nav.applications,
  "/admin/users": t.nav.users,
  "/admin/audit": t.nav.audit,
  "/admin/system": t.nav.system,
};

/** The pages with the seeded application filled in, each with the heading it opens with. */
export const pages = (appId: string) => pagePaths.map((path) => ({ path: path.replace("$appId", appId), name: headings[path] }));
