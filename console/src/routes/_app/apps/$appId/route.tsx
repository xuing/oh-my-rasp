import { createFileRoute, notFound, Outlet } from "@tanstack/react-router";
import { z } from "zod";
import { applicationsQuery } from "@/api/me";
import { writeLastApp } from "@/shell/last-app";

export const Route = createFileRoute("/_app/apps/$appId")({
  validateSearch: z.object({ env: z.string().optional().catch(undefined) }),
  loader: async ({ params, context: { queryClient } }) => {
    const { items } = await queryClient.ensureQueryData(applicationsQuery());
    if (!items.some((app) => app.id === params.appId)) throw notFound();
    writeLastApp(params.appId);
  },
  component: Outlet,
});
