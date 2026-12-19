import { z } from "zod";
import { zRole } from "@/api/gen/zod.gen";

export const usersSearch = z.object({
  q: z.string().max(200).optional().catch(undefined),
  role: zRole.optional().catch(undefined),
  status: z.enum(["active", "disabled"]).optional().catch(undefined),
  user: z.string().optional().catch(undefined),
  create: z.boolean().optional().catch(undefined),
});

export type UsersSearch = z.infer<typeof usersSearch>;
