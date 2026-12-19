import { createFileRoute } from "@tanstack/react-router";
import { InstancesPage } from "@/features/instances/instances-page";
import { instancesSearch } from "@/features/instances/search";

export const Route = createFileRoute("/_app/apps/$appId/instances")({
  validateSearch: instancesSearch,
  component: InstancesPage,
});
