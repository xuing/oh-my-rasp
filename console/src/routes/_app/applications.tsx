import { createFileRoute } from "@tanstack/react-router";
import { z } from "zod";
import { ApplicationsPage } from "@/features/applications/applications-page";
import { requirePage } from "@/shell/nav";

export const Route = createFileRoute("/_app/applications")({
  validateSearch: z.object({ create: z.boolean().optional().catch(undefined) }),
  beforeLoad: ({ context: { queryClient } }) => requirePage(queryClient, "/applications"),
  component: ApplicationsPage,
});
