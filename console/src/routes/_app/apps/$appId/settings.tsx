import { createFileRoute } from "@tanstack/react-router";
import { AppSettingsPage } from "@/features/app-settings/settings-page";

export const Route = createFileRoute("/_app/apps/$appId/settings")({
  component: AppSettingsPage,
});
