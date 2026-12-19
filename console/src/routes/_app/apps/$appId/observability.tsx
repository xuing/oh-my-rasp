import { createFileRoute } from "@tanstack/react-router";
import { ObservabilityPage, observabilitySearch } from "@/features/observability/observability-page";

export const Route = createFileRoute("/_app/apps/$appId/observability")({
  validateSearch: observabilitySearch,
  component: ObservabilityPage,
});
