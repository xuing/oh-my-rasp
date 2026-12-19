import { z } from "zod";
import type { Catalog } from "@/i18n/catalog";

const utf8Bytes = (value: string) => new TextEncoder().encode(value).length;

/** The server's rule: at least 8 characters, at most 72 bytes of UTF-8 (bcrypt's limit), never trimmed. */
export function passwordSchema(t: Catalog) {
  return z
    .string()
    .min(8, t.shell.passwordTooShort)
    .refine((value) => utf8Bytes(value) <= 72, t.shell.passwordTooLong);
}
