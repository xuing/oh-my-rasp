import { createFileRoute } from "@tanstack/react-router";
import { ProtectionPage } from "@/features/protection/protection-page";
import { requirePage } from "@/shell/nav";

export const Route = createFileRoute("/_app/apps/$appId/protection")({
  beforeLoad: ({ context: { queryClient } }) => requirePage(queryClient, "/apps/$appId/protection"),
  component: ProtectionPage,
});
