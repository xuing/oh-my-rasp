import { queryOptions } from "@tanstack/react-query";
import type { Operation } from "./invalidate";

type Call<TBody, TData> = (options: { body: TBody; signal: AbortSignal; throwOnError: true }) => Promise<{ data: TData }>;

/**
 * Query options for an operation that reads through POST (a preview, a validation, a rule test). Keyed like the
 * generated queries, so invalidateOperations reaches it and an identical body is served from the cache.
 */
export function postReadOptions<TBody, TData>(operation: Operation, call: Call<TBody, TData>, body: TBody) {
  return queryOptions({
    queryKey: [{ _id: operation, body }] as const,
    queryFn: async ({ signal }) => (await call({ body, signal, throwOnError: true })).data,
  });
}
