import { createFileRoute, redirect } from "@tanstack/react-router";
import { applicationsQuery, mayOf, meQuery } from "@/api/me";
import { readLastApp } from "@/shell/last-app";
import { firstAppPage } from "@/shell/nav";

export const Route = createFileRoute("/_app/")({
  loader: async ({ context: { queryClient } }) => {
    const [{ items }, me] = await Promise.all([queryClient.ensureQueryData(applicationsQuery()), queryClient.ensureQueryData(meQuery())]);
    const app = items.find((candidate) => candidate.id === readLastApp()) ?? items[0];
    if (!app) throw redirect({ to: "/applications", replace: true });
    throw redirect({ to: firstAppPage(mayOf(me)), params: { appId: app.id }, replace: true });
  },
});
