import { createFileRoute } from "@tanstack/react-router";
import { requireCapability } from "@/api/me";
import { UsersPage } from "@/features/users/users-page";
import { usersSearch } from "@/features/users/search";

export const Route = createFileRoute("/_app/admin/users")({
  validateSearch: usersSearch,
  beforeLoad: ({ context: { queryClient } }) => requireCapability(queryClient, "users:read"),
  component: UsersPage,
});
