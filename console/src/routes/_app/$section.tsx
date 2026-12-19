import { createFileRoute, notFound, redirect } from "@tanstack/react-router";
import { applicationsQuery } from "@/api/me";
import { readLastApp } from "@/shell/last-app";
import { legacyPaths } from "@/shell/nav";

export const Route = createFileRoute("/_app/$section")({
  loader: async ({ params, context: { queryClient } }) => {
    const target = legacyPaths[params.section];
    if (!target) throw notFound();
    if ("org" in target) throw redirect({ to: target.org, replace: true });
    const { items } = await queryClient.ensureQueryData(applicationsQuery());
    const app = items.find((candidate) => candidate.id === readLastApp()) ?? items[0];
    if (!app) throw redirect({ to: "/applications", replace: true });
    throw redirect({ to: target.app, params: { appId: app.id }, replace: true });
  },
});
