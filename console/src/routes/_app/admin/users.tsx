import { createFileRoute } from "@tanstack/react-router";
import { UsersPage } from "@/features/users/users-page";
import { usersSearch } from "@/features/users/search";
import { requirePage } from "@/shell/nav";

export const Route = createFileRoute("/_app/admin/users")({
  validateSearch: usersSearch,
  beforeLoad: ({ context: { queryClient } }) => requirePage(queryClient, "/admin/users"),
  component: UsersPage,
});
