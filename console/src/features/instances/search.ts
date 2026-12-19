import { z } from "zod";
import { zAgentPolicyStatus, zAgentStatus, zAgentVersionStatus } from "@/api/gen/zod.gen";

const list = <T extends z.ZodType>(item: T) => z.array(item).optional().catch(undefined);

export const instancesSearch = z.object({
  q: z.string().max(200).optional().catch(undefined),
  status: zAgentStatus.optional().catch(undefined),
  version: list(zAgentVersionStatus),
  policy: list(zAgentPolicyStatus),
  ignored: z.boolean().optional().catch(undefined),
  offset: z.number().int().min(0).optional().catch(undefined),
  agent: z.string().optional().catch(undefined),
});

export type InstancesSearch = z.infer<typeof instancesSearch>;

export const hasFilters = (search: InstancesSearch) => Boolean(search.q?.trim() || search.status || search.version?.length || search.policy?.length);
