import type { Actor } from "./gen/types.gen";

/** How the console names whoever did something: a person by name or email, otherwise the caller's fallback. */
export const actorName = (actor: Actor | undefined, fallback: string) => actor?.name || actor?.email || fallback;
