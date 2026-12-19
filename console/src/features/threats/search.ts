import { z } from "zod";
import type { ListEventsData } from "@/api/gen/types.gen";
import { zEventAction, zEventSeverity, zEventType } from "@/api/gen/zod.gen";
import { timeRangeSchema } from "@/lib/time-range";

const list = <T extends z.ZodType>(item: T) => z.array(item).optional().catch(undefined);

/** Everything the Threats page shows is in the URL, so a view can be shared and survives a reload. */
export const threatsSearch = z.object({
  q: z.string().max(200).optional().catch(undefined),
  type: list(zEventType),
  severity: list(zEventSeverity),
  action: list(zEventAction),
  hook: z.string().max(200).optional().catch(undefined),
  algorithm: z.string().max(200).optional().catch(undefined),
  range: timeRangeSchema.optional().catch(undefined),
  bin: z.boolean().optional().catch(undefined),
  event: z.string().optional().catch(undefined),
});

export type ThreatsSearch = z.infer<typeof threatsSearch>;
export type EventFilters = NonNullable<ListEventsData["query"]>;

const some = <T>(values: readonly T[] | undefined) => (values && values.length > 0 ? [...values] : undefined);

export function eventFilters(
  search: ThreatsSearch,
  scope: { applicationId: string; environmentId: string | undefined },
  from: string | undefined,
): EventFilters {
  return {
    application_id: scope.applicationId,
    environment_id: scope.environmentId,
    type: some(search.type),
    severity: some(search.severity),
    action: some(search.action),
    hook: search.hook || undefined,
    algorithm: search.algorithm || undefined,
    q: search.q?.trim() || undefined,
    from,
    deleted: search.bin || undefined,
  };
}

export const hasFilters = (search: ThreatsSearch) =>
  Boolean(search.q?.trim() || search.type?.length || search.severity?.length || search.action?.length || search.hook || search.algorithm);

export const clearedFilters = { q: undefined, type: undefined, severity: undefined, action: undefined, hook: undefined, algorithm: undefined } as const;
