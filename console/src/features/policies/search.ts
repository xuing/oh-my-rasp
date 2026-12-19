import { z } from "zod";

export const policiesSearch = z.object({
  q: z.string().max(200).optional().catch(undefined),
  archived: z.boolean().optional().catch(undefined),
  create: z.boolean().optional().catch(undefined),
});

export const policySearch = z.object({
  version: z.number().int().positive().optional().catch(undefined),
});
