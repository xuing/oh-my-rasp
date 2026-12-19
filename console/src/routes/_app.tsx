import { CancelledError } from "@tanstack/react-query";
import { createFileRoute, redirect } from "@tanstack/react-router";
import { ApiError } from "@/api/errors";
import { applicationsQuery, meQuery } from "@/api/me";
import { endSession, sessionState } from "@/lib/session";
import { AppShell, AppShellNotFound } from "@/shell/app-shell";

export const Route = createFileRoute("/_app")({
  beforeLoad: ({ location }) => {
    if (sessionState().kind === "anonymous") {
      throw redirect({ to: "/login", search: { redirect: location.href } });
    }
  },
  loader: async ({ context: { queryClient }, location, cause }) => {
    const load = () => Promise.all([queryClient.ensureQueryData(meQuery()), queryClient.ensureQueryData(applicationsQuery())]);
    try {
      // A load cancelled midway (the person changed meanwhile, which drops every query) has no answer: load again, as
      // whoever is signed in now.
      await load().catch((error: unknown) => {
        if (error instanceof CancelledError) return load();
        throw error;
      });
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
  notFoundComponent: AppShellNotFound,
});
