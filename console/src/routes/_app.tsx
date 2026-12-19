import { createFileRoute, redirect } from "@tanstack/react-router";
import { ApiError } from "@/api/errors";
import { applicationsQuery, meQuery } from "@/api/me";
import { endSession, sessionState } from "@/lib/session";
import { AppShell } from "@/shell/app-shell";
import { NotFound } from "@/shell/route-states";

export const Route = createFileRoute("/_app")({
  beforeLoad: ({ location }) => {
    if (sessionState().kind === "anonymous") {
      throw redirect({ to: "/login", search: { redirect: location.href } });
    }
  },
  loader: async ({ context: { queryClient }, location, cause }) => {
    try {
      await Promise.all([queryClient.ensureQueryData(meQuery()), queryClient.ensureQueryData(applicationsQuery())]);
    } catch (error) {
      // A token the server no longer accepts, found while entering: no page holds unsaved input yet, so sign in again
      // and come back here. A page already showing keeps itself and asks in the session dialog instead.
      if (cause === "enter" && error instanceof ApiError && error.code === "unauthorized") {
        endSession();
        throw redirect({ to: "/login", search: { redirect: location.href } });
      }
      throw error;
    }
  },
  component: AppShell,
  notFoundComponent: NotFound,
});
