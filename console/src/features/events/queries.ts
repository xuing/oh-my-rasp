import type { Operation } from "@/api/invalidate";

/** Operations whose results change when events move between the list, the recycle bin and oblivion. */
export const eventQueries = [
  "listEvents",
  "getEventFacets",
  "getEvent",
  "getOverviewAnalytics",
  "getObservabilityAnalytics",
] as const satisfies readonly Operation[];
