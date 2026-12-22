import { createFileRoute } from "@tanstack/react-router";
import { softwareSearch } from "@/features/software/search";
import { SoftwarePage } from "@/features/software/software-page";
import { requirePage } from "@/shell/nav";

export const Route = createFileRoute("/_app/apps/$appId/software")({
  validateSearch: softwareSearch,
  beforeLoad: ({ context: { queryClient } }) => requirePage(queryClient, "/apps/$appId/software"),
  component: SoftwarePage,
});
