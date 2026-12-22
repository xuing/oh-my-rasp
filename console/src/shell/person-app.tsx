import { hashKey, QueryClientProvider } from "@tanstack/react-query";
import { RouterProvider } from "@tanstack/react-router";
import { useEffect, useState } from "react";
import { createQueryClient } from "@/api/client";
import { applicationsQuery } from "@/api/me";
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
  // Routes resolve their application from the list; when its content changes, they resolve again. An answer equal to
  // the last one keeps its object, so a refetch that changes nothing does not.
  useEffect(() => {
    const hash = hashKey(applicationsQuery().queryKey);
    let last = queryClient.getQueryData(applicationsQuery().queryKey);
    return queryClient.getQueryCache().subscribe((event) => {
      const data = event.query.state.data;
      if (event.type !== "updated" || event.query.queryHash !== hash || data === undefined || data === last) return;
      last = data;
      void router.invalidate();
    });
  }, [queryClient, router]);
  return (
    <QueryClientProvider client={queryClient}>
      <RouterProvider router={router} />
    </QueryClientProvider>
  );
}
