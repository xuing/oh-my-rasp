import { createFileRoute } from "@tanstack/react-router";
import { requireCapability } from "@/api/me";
import { AuditPage } from "@/features/audit/audit-page";
import { auditSearch } from "@/features/audit/search";

export const Route = createFileRoute("/_app/admin/audit")({
  validateSearch: auditSearch,
  beforeLoad: ({ context: { queryClient } }) => requireCapability(queryClient, "audit_logs:read"),
  component: AuditPage,
});
