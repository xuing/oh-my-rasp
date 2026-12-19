import { notFound, useLocation, useParams, useSearch } from "@tanstack/react-router";
import type { Application } from "@/api/gen/types.gen";
import { useApplications } from "@/api/me";
import { readLastApp } from "./last-app";
import { appPages, type AppPagePath } from "./nav";

/**
 * For application pages: the application in the URL and its environment filter. An `env` that names none of its
 * environments (mistyped, or deleted since) is not found, like an unknown application: read as no filter, it would
 * widen the page to the whole application.
 */
export function useAppScope() {
  const { appId } = useParams({ from: "/_app/apps/$appId" });
  const { env } = useSearch({ from: "/_app/apps/$appId" });
  const app = useApplications().find((candidate) => candidate.id === appId);
  if (!app) throw notFound();
  const environment = app.environments.find((candidate) => candidate.id === env);
  if (env !== undefined && !environment) throw notFound();
  return { app, environment, environmentId: environment?.id };
}

/**
 * An object a detail URL names, checked against the page's scope: `null` when it belongs to another application or
 * to an environment other than the chosen one, which the page shows as not found, the way the API answers a read
 * outside the caller's reach.
 */
export function scoped<T extends { application_id: string; environment_id?: string }>(
  object: T | undefined,
  scope: { app: Application; environmentId: string | undefined },
): T | null | undefined {
  if (object === undefined) return undefined;
  const inScope = object.application_id === scope.app.id && (scope.environmentId === undefined || object.environment_id === scope.environmentId);
  return inScope ? object : null;
}

/** Search parameters that name something inside one application and environment: a page offset, an open detail. */
const scopeBound = ["offset", "agent", "event", "dependency", "finding"];

/** The search to keep when the environment changes: filters stay, offsets and open details belong to the old one. */
export function withEnvironment(previous: Record<string, unknown>, env: string | undefined) {
  return { ...Object.fromEntries(Object.entries(previous).filter(([key]) => !scopeBound.includes(key))), env };
}

/** For the shell, which also renders on organization pages: there it keeps the last application so navigation stays put. */
export function useCurrentApp(): { app: Application | undefined; inAppRoute: boolean; env: string | undefined } {
  const apps = useApplications();
  const { appId } = useParams({ strict: false });
  const { env } = useSearch({ strict: false });
  const app = apps.find((candidate) => candidate.id === (appId ?? readLastApp())) ?? (appId ? undefined : apps[0]);
  const validEnv = appId && app?.environments.some((environment) => environment.id === env) ? env : undefined;
  return { app, inAppRoute: appId !== undefined, env: validEnv };
}

/** Which application page the URL is on, so switching applications keeps the reader on the same kind of page. */
export function useCurrentAppPage(): AppPagePath | undefined {
  const pathname = useLocation({ select: (location) => location.pathname });
  const { appId } = useParams({ strict: false });
  if (!appId) return undefined;
  return appPages.find((page) => pathname.startsWith(page.to.replace("$appId", appId)))?.to;
}
