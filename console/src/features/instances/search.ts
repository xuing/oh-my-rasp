import { z } from "zod";
import { zListAgentsQuery } from "@/api/gen/zod.gen";
import { listFilter } from "@/lib/search";

const query = zListAgentsQuery.shape;

export const instancesSearch = z.object({
  q: query.q.catch(undefined),
  status: query.status.catch(undefined),
  version: listFilter(query.version_status),
  policy: listFilter(query.policy_status),
  ignored: z.boolean().optional().catch(undefined),
  offset: z.number().int().min(0).optional().catch(undefined),
  agent: z.string().optional().catch(undefined),
});

export type InstancesSearch = z.infer<typeof instancesSearch>;

export const hasFilters = (search: InstancesSearch) => Boolean(search.q?.trim() || search.status || search.version?.length || search.policy?.length);

export const clearedFilters = { q: undefined, status: undefined, version: undefined, policy: undefined } as const;
