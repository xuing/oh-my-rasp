import { createFileRoute } from "@tanstack/react-router";
import { requireCapability } from "@/api/me";
import { SystemPage } from "@/features/system/system-page";

export const Route = createFileRoute("/_app/admin/system")({
  beforeLoad: ({ context: { queryClient } }) => requireCapability(queryClient, "system:manage"),
  component: SystemPage,
});
