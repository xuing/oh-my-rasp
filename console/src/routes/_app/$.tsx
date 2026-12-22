import { createFileRoute, notFound } from "@tanstack/react-router";

// Any other path, at any depth, is not found: the shell's route shows that inside the shell, navigation in reach.
export const Route = createFileRoute("/_app/$")({
  beforeLoad: () => {
    throw notFound();
  },
});
