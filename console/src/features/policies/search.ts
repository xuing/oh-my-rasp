import { z } from "zod";

export const policiesSearch = z.object({
  q: z.string().max(200).optional().catch(undefined),
  archived: z.boolean().optional().catch(undefined),
  create: z.boolean().optional().catch(undefined),
});

export const policySearch = z.object({
  version: z.number().int().positive().optional().catch(undefined),
  /** The saved version's rule filter and the rule open in its sheet, so a reload or a shared link shows the same. */
  q: z.string().max(200).optional().catch(undefined),
  // A rule id is the server's, of any length the contract allows; a cap here would drop a link to a stored rule.
  rule: z.string().optional().catch(undefined),
});
