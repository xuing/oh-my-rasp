import { createFileRoute } from "@tanstack/react-router";
import { threatsSearch } from "@/features/threats/search";
import { ThreatsPage } from "@/features/threats/threats-page";
import { requirePage } from "@/shell/nav";

export const Route = createFileRoute("/_app/apps/$appId/threats")({
  validateSearch: threatsSearch,
  beforeLoad: ({ context: { queryClient } }) => requirePage(queryClient, "/apps/$appId/threats"),
  component: ThreatsPage,
});
