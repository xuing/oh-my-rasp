import { createFileRoute } from "@tanstack/react-router";
import { ProtectionPage } from "@/features/protection/protection-page";

export const Route = createFileRoute("/_app/apps/$appId/protection")({
  component: ProtectionPage,
});
