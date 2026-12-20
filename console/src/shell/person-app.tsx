import { QueryClientProvider } from "@tanstack/react-query";
import { RouterProvider } from "@tanstack/react-router";
import { useEffect, useState } from "react";
import { createQueryClient } from "@/api/client";
import { subscribeSession, usePerson } from "@/lib/session";
import { createAppRouter } from "@/router";

/**
 * The console, mounted once per person. A change of person unmounts everything the previous one's screens held (cache,
 * router state, drafts, selections, open sheets) and starts afresh, so isolation between people is structural rather
 * than something each screen checks.
 */
export function PersonApp() {
  return <App key={usePerson().generation} />;
}

function App() {
  const [{ queryClient, router }] = useState(() => {
    const queryClient = createQueryClient();
    return { queryClient, router: createAppRouter(queryClient) };
  });
  // The same person signing in again after their session expired keeps their screens; what those show is refreshed.
  useEffect(
    () =>
      subscribeSession((next, previous) => {
        if (previous.kind === "expired" && next.kind === "active") void queryClient.invalidateQueries();
      }),
    [queryClient],
  );
  return (
    <QueryClientProvider client={queryClient}>
      <RouterProvider router={router} />
    </QueryClientProvider>
  );
}
