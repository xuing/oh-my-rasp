import type { en } from "./en.ts";

/**
 * The shape every catalog must have: the English catalog with its literal
 * strings widened to `string`. `zh` and `ja` are typed as `Catalog`, so a
 * missing key, an extra key or a wrong interpolation signature is a compile
 * error rather than a runtime fallback to English.
 */
type Widen<T> = T extends string
  ? string
  : T extends (...args: infer A) => string
    ? (...args: A) => string
    : { readonly [K in keyof T]: Widen<T[K]> };

export type Catalog = Widen<typeof en>;
