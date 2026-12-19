import { createFileRoute, notFound, Outlet } from "@tanstack/react-router";
import { z } from "zod";
import { applicationsQuery } from "@/api/me";
import { writeLastApp } from "@/shell/last-app";

export const Route = createFileRoute("/_app/apps/$appId")({
  validateSearch: z.object({ env: z.string().optional().catch(undefined) }),
  loaderDeps: ({ search }) => ({ env: search.env }),
  // Everything on an application page belongs to its application and environment: a selection, an open
  // confirmation, a secret just revealed. Switching either starts the pages over instead of carrying them along.
  remountDeps: ({ params, search }) => [params.appId, search.env],
  loader: async ({ params, deps, context: { queryClient } }) => {
    const known = ({ items }: { items: { id: string; environments: { id: string }[] }[] }) =>
      items.some((app) => app.id === params.appId && (deps.env === undefined || app.environments.some((environment) => environment.id === deps.env)));
    // An application or environment created a moment ago (here or in another tab) may be missing from a cached list.
    if (!known(await queryClient.ensureQueryData(applicationsQuery())) && !known(await queryClient.fetchQuery({ ...applicationsQuery(), staleTime: 0 }))) {
      throw notFound();
    }
    writeLastApp(params.appId);
  },
  component: Outlet,
});
