import { type QueryClient, queryOptions, useSuspenseQuery } from "@tanstack/react-query";
import { notFound } from "@tanstack/react-router";
import { getMeOptions, listApplicationsOptions } from "./gen/@tanstack/react-query.gen";
import type { Application, Capability } from "./gen/types.gen";

export const meQuery = () => getMeOptions();

export const applicationsQuery = () => queryOptions({ ...listApplicationsOptions(), refetchInterval: 60_000 });

export function useMe() {
  const { data } = useSuspenseQuery(meQuery());
  return { user: data.user, capabilities: data.capabilities, can: (capability: Capability) => data.capabilities.includes(capability) };
}

export function useApplications(): Application[] {
  return useSuspenseQuery(applicationsQuery()).data.items;
}

/** When the application list was last read: an edit form based on an application or environment reconciles at each read. */
export function useApplicationsFetchedAt(): number {
  return useSuspenseQuery(applicationsQuery()).dataUpdatedAt;
}

/** A page the caller may not open reads as not found, the way the API answers a read outside the caller's reach. */
export async function requireCapability(queryClient: QueryClient, capability: Capability) {
  const me = await queryClient.ensureQueryData(meQuery());
  if (!me.capabilities.includes(capability)) throw notFound();
}
