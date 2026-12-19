import { createFileRoute } from "@tanstack/react-router";
import { PoliciesPage } from "@/features/policies/policies-page";
import { policiesSearch } from "@/features/policies/search";

export const Route = createFileRoute("/_app/policies/")({
  validateSearch: policiesSearch,
  component: PoliciesPage,
});
