import { z } from "zod";

/**
 * A URL member for a list filter, held to the API's rule for the request member it feeds (its values and how many),
 * so a hand-edited URL never builds a request the client refuses before sending. Repeating a value selects it once;
 * a list the API would refuse is dropped. Scalar filters use the generated member with `.catch(undefined)`.
 */
export function listFilter<V extends string>(member: z.ZodOptional<z.ZodArray<z.ZodType<V, V>>>) {
  const list = member.unwrap();
  return z
    .array(list.element)
    .transform((values) => [...new Set(values)])
    .pipe(list)
    .optional()
    .catch(undefined);
}

/**
 * Whether every word typed begins a word of the text: "se" finds Settings, not "payments-users". Chinese and Japanese
 * put no spaces between words, so there a match counts anywhere.
 */
export function startsWords(text: string, typed: string): boolean {
  const words = typed.toLowerCase().split(/\s+/).filter(Boolean);
  return words.every((word) => {
    const start = /^[a-z0-9]/.test(word) ? "(?<![a-z0-9])" : "";
    return new RegExp(start + word.replace(/[\\^$.*+?()[\]{}|]/g, "\\$&")).test(text.toLowerCase());
  });
}
