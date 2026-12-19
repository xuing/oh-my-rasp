import { queryOptions } from "@tanstack/react-query";
import type * as sdk from "./gen/sdk.gen";

/** An operation of the API, named as the generated SDK names it; generated query keys carry it as `_id`. */
type Operation = keyof typeof sdk;

type Call<TBody, TData> = (options: { body: TBody; signal: AbortSignal; throwOnError: true }) => Promise<{ data: TData }>;

/**
 * Query options for an operation that reads through POST (a preview, a validation, a rule test). Keyed like the
 * generated queries, so an identical body is served from the cache and a write invalidates it like any other read.
 */
export function postReadOptions<TBody, TData>(operation: Operation, call: Call<TBody, TData>, body: TBody) {
  return queryOptions({
    queryKey: [{ _id: operation, body }] as const,
    queryFn: async ({ signal }) => (await call({ body, signal, throwOnError: true })).data,
  });
}
