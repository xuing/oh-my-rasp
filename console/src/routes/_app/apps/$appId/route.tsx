import { createFileRoute, notFound, Outlet } from "@tanstack/react-router";
import { z } from "zod";
import type { Application } from "@/api/gen/types.gen";
import { applicationsQuery } from "@/api/me";
import { writeLastApp } from "@/shell/last-app";

/**
 * The environment a link names, as written. The router reads `?env=123` as a number and `?env=true` as a boolean; such a
 * value is kept as its text, which names no environment, so the page is not found instead of widening to the whole
 * application, where a write would reach every environment.
 */
const environmentParam = z
  .string()
  .optional()
  .catch(({ input }) => JSON.stringify(input));

export const Route = createFileRoute("/_app/apps/$appId")({
  validateSearch: z.object({ env: environmentParam }),
  loaderDeps: ({ search }) => ({ env: search.env }),
  // Everything on an application page belongs to its application and environment: a selection, an open
  // confirmation, a secret just revealed. Switching either starts the pages over instead of carrying them along.
  remountDeps: ({ params, search }) => [params.appId, search.env],
  // The one place that decides whether the application and environment exist; pages read them from here. It runs
  // again whenever the application list changes, so one deleted elsewhere turns this route not found.
  loader: async ({ params, deps, context: { queryClient } }) => {
    const find = ({ items }: { items: Application[] }) =>
      items.find((app) => app.id === params.appId && (deps.env === undefined || app.environments.some((environment) => environment.id === deps.env)));
    // An application or environment created a moment ago (here or in another tab) may be missing from a cached list.
    const app = find(await queryClient.ensureQueryData(applicationsQuery())) ?? find(await queryClient.fetchQuery({ ...applicationsQuery(), staleTime: 0 }));
    if (!app) throw notFound();
    writeLastApp(params.appId);
    return { app };
  },
  component: Outlet,
});
