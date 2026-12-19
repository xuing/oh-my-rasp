import { type FieldValues, get, type Path, type UseFormReturn } from "react-hook-form";
import { type ErrorOverrides, errorMessage, fieldErrorMap } from "@/api/errors";
import type { Catalog } from "@/i18n/catalog";

/**
 * Puts each server field error on the form field it names. Whatever no field can show (a refusal without fields,
 * or an error for a member this form does not edit) becomes the form's root error, which <FormError> renders and
 * the next submit clears, so a refused submit always says why.
 */
export function applyFieldErrors<T extends FieldValues>(
  form: Pick<UseFormReturn<T>, "getValues" | "setError">,
  error: unknown,
  t: Catalog,
  overrides?: ErrorOverrides,
) {
  const values = form.getValues();
  const entries = Object.entries(fieldErrorMap(error, t));
  const placed = entries.filter(([name]) => get(values, name) !== undefined);
  for (const [name, message] of placed) form.setError(name as Path<T>, { type: "server", message }, { shouldFocus: true });
  if (placed.length < entries.length || entries.length === 0) {
    form.setError("root.server", { type: "server", message: errorMessage(error, t, overrides) });
  }
}
