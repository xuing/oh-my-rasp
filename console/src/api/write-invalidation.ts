import { MutationCache, type QueryClient } from "@tanstack/react-query";
import { ApiError } from "./errors";

declare module "@tanstack/react-query" {
  interface Register {
    /**
     * `invalidates: false`: nothing cached can have changed (an export, a test send), or the cache is about to be
     * discarded (sign-out, where a refetch would race the revoked token).
     */
    mutationMeta: { invalidates?: false };
  }
}

/** A refused write that means the screen shows something changed or gone since it loaded. */
function showsOutdatedState(error: unknown): boolean {
  return error instanceof ApiError && (error.code === "conflict" || error.code === "not_found");
}

/**
 * A write can change any view, so after one every cached read goes stale and what is on screen refetches;
 * per-write lists of affected reads are how views went stale before. Reads already in flight are cancelled first:
 * one that started before the write would otherwise be reused by the refetch and land as the fresh answer. This runs
 * after the mutation's own onSuccess has finished, so a page that navigates away from what it deleted is gone before
 * the refetch, and the write's promise resolves once that refetch has settled (answered or failed).
 */
export function invalidatingMutationCache(client: () => QueryClient) {
  return new MutationCache({
    onSettled: async (_data, error, _variables, _context, mutation) => {
      if (mutation.meta?.invalidates === false) return;
      if (error !== null && !showsOutdatedState(error)) return;
      const queryClient = client();
      await queryClient.cancelQueries();
      await queryClient.invalidateQueries();
    },
  });
}
