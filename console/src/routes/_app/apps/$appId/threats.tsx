import { createFileRoute } from "@tanstack/react-router";
import { threatsSearch } from "@/features/threats/search";
import { ThreatsPage } from "@/features/threats/threats-page";

export const Route = createFileRoute("/_app/apps/$appId/threats")({
  validateSearch: threatsSearch,
  component: ThreatsPage,
});
