import { createFileRoute } from "@tanstack/react-router";
import { AlertsPage } from "@/features/alerts/alerts-page";
import { alertsSearch } from "@/features/alerts/search";
import { requirePage } from "@/shell/nav";

export const Route = createFileRoute("/_app/alerts/")({
  validateSearch: alertsSearch,
  beforeLoad: ({ context: { queryClient } }) => requirePage(queryClient, "/alerts"),
  component: AlertsPage,
});
