import { createFileRoute } from "@tanstack/react-router";
import { SystemPage } from "@/features/system/system-page";
import { requirePage } from "@/shell/nav";

export const Route = createFileRoute("/_app/admin/system")({
  beforeLoad: ({ context: { queryClient } }) => requirePage(queryClient, "/admin/system"),
  component: SystemPage,
});
