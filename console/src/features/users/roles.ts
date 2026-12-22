import type { Role, User } from "@/api/gen/types.gen";

/** Each role holds every permission of the roles after it, so a user's strongest role says what they may do. */
export const roles = ["admin", "security_engineer", "viewer"] as const satisfies readonly Role[];

export const primaryRole = (user: Pick<User, "roles">): Role => roles.find((role) => user.roles.includes(role)) ?? "viewer";
