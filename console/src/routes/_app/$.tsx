import { createFileRoute, notFound } from "@tanstack/react-router";

// Any other path, at any depth, is not found inside the shell: a signed-in reader keeps the navigation to go elsewhere.
export const Route = createFileRoute("/_app/$")({
  beforeLoad: () => {
    throw notFound();
  },
});
