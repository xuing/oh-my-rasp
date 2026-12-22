import { z } from "zod";
import type { EventType, ListEventsData } from "@/api/gen/types.gen";
import { zListEventsQuery } from "@/api/gen/zod.gen";
import { listFilter } from "@/lib/search";
import { timeRangeSchema } from "@/lib/time-range";

const query = zListEventsQuery.shape;

/** Everything the Threats page shows is in the URL, so a view can be shared and survives a reload. */
export const threatsSearch = z.object({
  q: query.q.catch(undefined),
  type: listFilter(query.type),
  severity: listFilter(query.severity),
  action: listFilter(query.action),
  hook: query.hook.catch(undefined),
  algorithm: query.algorithm.catch(undefined),
  agent: query.agent_id.catch(undefined),
  policy: query.policy_id.catch(undefined),
  remote_addr: query.remote_addr.catch(undefined),
  // A preset window, or `custom` with bounds of its own; either bound may be open.
  range: z
    .union([timeRangeSchema, z.literal("custom")])
    .optional()
    .catch(undefined),
  from: query.from.catch(undefined),
  to: query.to.catch(undefined),
  bin: z.boolean().optional().catch(undefined),
  event: z.string().optional().catch(undefined),
});

export type ThreatsSearch = z.infer<typeof threatsSearch>;
export type EventFilters = NonNullable<ListEventsData["query"]>;

const some = <T>(values: readonly T[] | undefined) => (values && values.length > 0 ? [...values] : undefined);

/**
 * The types of event the page lists. It opens on attacks, what someone comes for; performance samples and errors are a
 * choice, and an empty `type` in the URL is every type. The recycle bin lists whatever was put there.
 */
export const shownTypes = (search: Pick<ThreatsSearch, "type" | "bin">): readonly EventType[] => search.type ?? (search.bin ? [] : defaultTypes);
const defaultTypes: readonly EventType[] = ["attack"];

/** The URL member for a choice of types: none for what the page opens on. */
export const typeParam = (types: readonly EventType[], bin: boolean | undefined) =>
  types.length === (bin ? 0 : 1) && (bin || types[0] === "attack") ? undefined : [...types];

/** The query for what the page shows. `from` is the start of a preset window, fixed when it was chosen. */
export function eventFilters(
  search: ThreatsSearch,
  scope: { applicationId: string; environmentId: string | undefined },
  from: string | undefined,
): EventFilters {
  const custom = search.range === "custom";
  return {
    application_id: scope.applicationId,
    environment_id: scope.environmentId,
    type: some(shownTypes(search)),
    severity: some(search.severity),
    action: some(search.action),
    hook: search.hook || undefined,
    algorithm: search.algorithm || undefined,
    agent_id: search.agent || undefined,
    policy_id: search.policy || undefined,
    remote_addr: search.remote_addr || undefined,
    q: search.q?.trim() || undefined,
    from: custom ? search.from : from,
    to: custom ? search.to : undefined,
    deleted: search.bin || undefined,
  };
}

export const hasFilters = (search: ThreatsSearch) =>
  Boolean(
    search.q?.trim() ||
    search.type ||
    search.severity?.length ||
    search.action?.length ||
    search.hook ||
    search.algorithm ||
    search.agent ||
    search.policy ||
    search.remote_addr,
  );

export const clearedFilters = {
  q: undefined,
  type: undefined,
  severity: undefined,
  action: undefined,
  hook: undefined,
  algorithm: undefined,
  agent: undefined,
  policy: undefined,
  remote_addr: undefined,
} as const;
