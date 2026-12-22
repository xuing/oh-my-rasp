import { z } from "zod";
import { zPassword } from "../api/gen/zod.gen.ts";
import type { Catalog } from "../i18n/catalog.ts";

/** The contract's minimum length. */
export const passwordMinimum = zPassword.minLength ?? 8;
/** bcrypt reads at most 72 bytes; the server refuses more rather than ignore the rest. The contract cannot say bytes. */
export const passwordMaximumBytes = 72;

const utf8Bytes = (value: string) => new TextEncoder().encode(value).length;

/** The server's rule, never trimmed: the contract's minimum length and at most 72 bytes of UTF-8. */
export function passwordSchema(t: Catalog) {
  return z
    .string()
    .min(passwordMinimum, t.shell.passwordTooShort(passwordMinimum))
    .refine((value) => utf8Bytes(value) <= passwordMaximumBytes, t.shell.passwordTooLong(passwordMaximumBytes));
}

/** What a password field says before anything is typed: both limits, the same ones the schema enforces. */
export const passwordHint = (t: Catalog) => t.shell.passwordHint(passwordMinimum, passwordMaximumBytes);
