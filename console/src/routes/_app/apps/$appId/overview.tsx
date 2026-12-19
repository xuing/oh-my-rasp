import { createFileRoute } from "@tanstack/react-router";
import { OverviewPage, overviewSearch } from "@/features/overview/overview-page";

export const Route = createFileRoute("/_app/apps/$appId/overview")({
  validateSearch: overviewSearch,
  component: OverviewPage,
});
