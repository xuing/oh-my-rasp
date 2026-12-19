import { createFileRoute } from "@tanstack/react-router";
import { z } from "zod";
import { ApplicationsPage } from "@/features/applications/applications-page";

export const Route = createFileRoute("/_app/applications")({
  validateSearch: z.object({ create: z.boolean().optional().catch(undefined) }),
  component: ApplicationsPage,
});
