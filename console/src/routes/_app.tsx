import { createFileRoute, redirect } from "@tanstack/react-router";
import { applicationsQuery, meQuery } from "@/api/me";
import { sessionState } from "@/lib/session";
import { AppShell } from "@/shell/app-shell";
import { NotFound } from "@/shell/route-states";

export const Route = createFileRoute("/_app")({
  beforeLoad: ({ location }) => {
    if (sessionState().kind === "anonymous") {
      throw redirect({ to: "/login", search: { redirect: location.href } });
    }
  },
  loader: ({ context: { queryClient } }) =>
    Promise.all([queryClient.ensureQueryData(meQuery()), queryClient.ensureQueryData(applicationsQuery())]),
  component: AppShell,
  notFoundComponent: NotFound,
});
