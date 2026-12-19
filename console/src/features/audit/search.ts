import { z } from "zod";
import { timeRangeSchema } from "@/lib/time-range";

export const auditSearch = z.object({
  actor: z.string().optional().catch(undefined),
  action: z.string().max(100).optional().catch(undefined),
  resource: z.string().max(200).optional().catch(undefined),
  range: timeRangeSchema.optional().catch(undefined),
  entry: z.string().optional().catch(undefined),
});

export type AuditSearch = z.infer<typeof auditSearch>;
