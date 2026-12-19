import { createFileRoute, redirect } from "@tanstack/react-router";
import { applicationsQuery } from "@/api/me";
import { readLastApp } from "@/shell/last-app";

export const Route = createFileRoute("/_app/")({
  loader: async ({ context: { queryClient } }) => {
    const { items } = await queryClient.ensureQueryData(applicationsQuery());
    const app = items.find((candidate) => candidate.id === readLastApp()) ?? items[0];
    if (!app) throw redirect({ to: "/applications", replace: true });
    throw redirect({ to: "/apps/$appId/overview", params: { appId: app.id }, replace: true });
  },
});
