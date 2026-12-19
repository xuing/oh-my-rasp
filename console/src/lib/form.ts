import type { FieldValues, Path, UseFormReturn } from "react-hook-form";
import { fieldErrorMap } from "@/api/errors";
import type { Catalog } from "@/i18n/catalog";

/** Puts the server's field errors on the matching inputs; returns whether any matched a field. */
export function applyFieldErrors<T extends FieldValues>(form: UseFormReturn<T>, error: unknown, t: Catalog): boolean {
  const entries = Object.entries(fieldErrorMap(error, t));
  for (const [name, message] of entries) form.setError(name as Path<T>, { type: "server", message }, { shouldFocus: true });
  return entries.length > 0;
}
