import { z } from "zod";
import { zListUsersQuery } from "@/api/gen/zod.gen";

export const usersSearch = z.object({
  q: zListUsersQuery.shape.q.catch(undefined),
  role: zListUsersQuery.shape.role.catch(undefined),
  status: zListUsersQuery.shape.status.catch(undefined),
  user: z.string().optional().catch(undefined),
  create: z.boolean().optional().catch(undefined),
});

export type UsersSearch = z.infer<typeof usersSearch>;
