import { createRouter } from "@tanstack/react-router";
import { queryClient } from "@/api/client";
import { routeTree } from "./routeTree.gen";
import { RouteError, RoutePending } from "./shell/route-states";

export const router = createRouter({
  routeTree,
  context: { queryClient },
  defaultPreload: "intent",
  defaultPreloadStaleTime: 0,
  defaultPendingComponent: RoutePending,
  defaultErrorComponent: RouteError,
  scrollRestoration: true,
});

declare module "@tanstack/react-router" {
  interface Register {
    router: typeof router;
  }
}
