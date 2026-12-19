import type { QueryClient } from "@tanstack/react-query";
import type * as sdk from "./gen/sdk.gen";

/** An operation of the API, named as the generated SDK names it; generated query keys carry it as `_id`. */
export type Operation = keyof typeof sdk;

type GeneratedKey = { _id?: string };

/** Marks every cached query of the named operations stale, whatever its parameters, so visible lists refetch. */
export function invalidateOperations(queryClient: QueryClient, operations: readonly Operation[]) {
  const names = new Set<string>(operations);
  return queryClient.invalidateQueries({
    predicate: (query) => names.has((query.queryKey[0] as GeneratedKey | undefined)?._id ?? ""),
  });
}
