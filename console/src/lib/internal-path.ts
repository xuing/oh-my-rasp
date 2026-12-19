import { z } from "zod";

/** A same-origin path ("/apps/x?y"), never "//host" or "/\host", so a redirect parameter cannot leave the console. */
export const internalPath = z.string().regex(/^\/(?![/\\])/);
