import { createFileRoute, redirect } from "@tanstack/react-router";
import { mayOf, meQuery } from "@/api/me";
import { firstAppPage } from "@/shell/nav";

export const Route = createFileRoute("/_app/apps/$appId/")({
  beforeLoad: async ({ context: { queryClient }, params, search }) => {
    const me = await queryClient.ensureQueryData(meQuery());
    throw redirect({ to: firstAppPage(mayOf(me)), params, search, replace: true });
  },
});
