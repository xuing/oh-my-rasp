import { createFileRoute } from "@tanstack/react-router";
import { ObservabilityPage, observabilitySearch } from "@/features/observability/observability-page";
import { requirePage } from "@/shell/nav";

export const Route = createFileRoute("/_app/apps/$appId/observability")({
  validateSearch: observabilitySearch,
  beforeLoad: ({ context: { queryClient } }) => requirePage(queryClient, "/apps/$appId/observability"),
  component: ObservabilityPage,
});
