import { createFileRoute } from "@tanstack/react-router";
import { OverviewPage, overviewSearch } from "@/features/overview/overview-page";
import { requirePage } from "@/shell/nav";

export const Route = createFileRoute("/_app/apps/$appId/overview")({
  validateSearch: overviewSearch,
  beforeLoad: ({ context: { queryClient } }) => requirePage(queryClient, "/apps/$appId/overview"),
  component: OverviewPage,
});
