import { z } from "zod";
import type { Catalog } from "@/i18n/catalog";

/** A required name, trimmed rather than refused, with the server's length limit and a message in the reader's language. */
export const nameSchema = (t: Catalog, max = 80) => z.string().trim().min(1, t.validation.nameRequired).max(max, t.validation.atMost(max));

/** Optional free text, trimmed, with the server's length limit. */
export const textSchema = (t: Catalog, max: number) => z.string().trim().max(max, t.validation.atMost(max));
