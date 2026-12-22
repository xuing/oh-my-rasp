import { createFileRoute } from "@tanstack/react-router";
import { PolicyPage } from "@/features/policies/policy-page";
import { policySearch } from "@/features/policies/search";
import { requirePage } from "@/shell/nav";

export const Route = createFileRoute("/_app/policies/$policyId")({
  validateSearch: policySearch,
  beforeLoad: ({ context: { queryClient } }) => requirePage(queryClient, "/policies"),
  component: PolicyPage,
});
