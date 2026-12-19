import { z } from "zod";
import { zListAuditLogsQuery } from "@/api/gen/zod.gen";
import { timeRangeSchema } from "@/lib/time-range";

export const auditSearch = z.object({
  actor: zListAuditLogsQuery.shape.actor_id.catch(undefined),
  action: zListAuditLogsQuery.shape.action.catch(undefined),
  resource: zListAuditLogsQuery.shape.resource.catch(undefined),
  range: timeRangeSchema.optional().catch(undefined),
  entry: z.string().optional().catch(undefined),
});

export type AuditSearch = z.infer<typeof auditSearch>;
