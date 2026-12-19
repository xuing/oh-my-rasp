import { createFileRoute } from "@tanstack/react-router";
import { AppSettingsPage } from "@/features/app-settings/settings-page";
import { requirePage } from "@/shell/nav";

export const Route = createFileRoute("/_app/apps/$appId/settings")({
  beforeLoad: ({ context: { queryClient } }) => requirePage(queryClient, "/apps/$appId/settings"),
  component: AppSettingsPage,
});
