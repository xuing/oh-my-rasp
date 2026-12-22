import { type QueryClient, queryOptions, useSuspenseQuery } from "@tanstack/react-query";
import { notFound } from "@tanstack/react-router";
import { getMeOptions, listApplicationsOptions } from "./gen/@tanstack/react-query.gen";
import { type OperationId, operationCapability } from "./gen/capabilities.gen";
import type { Application, Me } from "./gen/types.gen";

export const meQuery = () => getMeOptions();

export const applicationsQuery = () => queryOptions({ ...listApplicationsOptions(), refetchInterval: 60_000 });

/** Whether the caller may call an operation of the API. What each one asks for is the contract's to say. */
export type May = (operation: OperationId) => boolean;

export const mayOf =
  (me: Me): May =>
  (operation) =>
    me.capabilities.includes(operationCapability[operation]);

export function useMe() {
  const { data } = useSuspenseQuery(meQuery());
  return { user: data.user, may: mayOf(data) };
}

export function useApplications(): Application[] {
  return useSuspenseQuery(applicationsQuery()).data.items;
}

/** When the application list was last read: an edit form based on an application or environment reconciles at each read. */
export function useApplicationsFetchedAt(): number {
  return useSuspenseQuery(applicationsQuery()).dataUpdatedAt;
}

/** A page the caller may not open reads as not found, the way the API answers a read outside the caller's reach. */
export async function requireOperation(queryClient: QueryClient, operation: OperationId) {
  if (!mayOf(await queryClient.ensureQueryData(meQuery()))(operation)) throw notFound();
}
