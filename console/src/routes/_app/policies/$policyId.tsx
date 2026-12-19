import { createFileRoute } from "@tanstack/react-router";
import { PolicyPage } from "@/features/policies/policy-page";
import { policySearch } from "@/features/policies/search";

export const Route = createFileRoute("/_app/policies/$policyId")({
  validateSearch: policySearch,
  component: PolicyPage,
});
