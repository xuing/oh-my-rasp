import { createFileRoute } from "@tanstack/react-router";
import { AuditPage } from "@/features/audit/audit-page";
import { auditSearch } from "@/features/audit/search";
import { requirePage } from "@/shell/nav";

export const Route = createFileRoute("/_app/admin/audit")({
  validateSearch: auditSearch,
  beforeLoad: ({ context: { queryClient } }) => requirePage(queryClient, "/admin/audit"),
  component: AuditPage,
});
