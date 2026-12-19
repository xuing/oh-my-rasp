import { z } from "zod";
import { zListAlertDeliveriesQuery } from "@/api/gen/zod.gen";

/** `scope` filters rules and deliveries: an application id, or `organization` for rules that belong to no application. */
export const alertsSearch = z.object({
  view: z.enum(["rules", "deliveries"]).optional().catch(undefined),
  scope: z.string().max(100).optional().catch(undefined),
  status: zListAlertDeliveriesQuery.shape.status.catch(undefined),
  rule: z.string().optional().catch(undefined),
  create: z.boolean().optional().catch(undefined),
});

export type AlertsSearch = z.infer<typeof alertsSearch>;
export const organizationScope = "organization";
