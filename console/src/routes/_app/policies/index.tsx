import { createFileRoute } from "@tanstack/react-router";
import { PoliciesPage } from "@/features/policies/policies-page";
import { policiesSearch } from "@/features/policies/search";
import { requirePage } from "@/shell/nav";

export const Route = createFileRoute("/_app/policies/")({
  validateSearch: policiesSearch,
  beforeLoad: ({ context: { queryClient } }) => requirePage(queryClient, "/policies"),
  component: PoliciesPage,
});
