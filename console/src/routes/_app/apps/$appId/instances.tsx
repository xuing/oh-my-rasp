import { createFileRoute } from "@tanstack/react-router";
import { InstancesPage } from "@/features/instances/instances-page";
import { instancesSearch } from "@/features/instances/search";
import { requirePage } from "@/shell/nav";

export const Route = createFileRoute("/_app/apps/$appId/instances")({
  validateSearch: instancesSearch,
  beforeLoad: ({ context: { queryClient } }) => requirePage(queryClient, "/apps/$appId/instances"),
  component: InstancesPage,
});
