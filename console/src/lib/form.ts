import { useState } from "react";
import { type FieldValues, get, type Path, type Resolver, useForm, type UseFormSetError } from "react-hook-form";
import { type ErrorOverrides, errorMessage, fieldErrorMap } from "@/api/errors";
import type { Catalog } from "@/i18n/catalog";

/**
 * Puts each server field error on the form field it names. Whatever no field can show (a refusal without fields,
 * or an error for a member this form does not edit) becomes the form's root error, which <FormError> renders and
 * the next submit clears, so a refused submit always says why.
 */
export function applyFieldErrors<T extends FieldValues>(
  form: { getValues: () => T; setError: UseFormSetError<T> },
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

/** Whether two form values are the same JSON-like value. A member holding `undefined` counts as absent. */
export function sameValue(a: unknown, b: unknown): boolean {
  if (Object.is(a, b)) return true;
  if (typeof a !== "object" || typeof b !== "object" || a === null || b === null || Array.isArray(a) !== Array.isArray(b)) return false;
  const members = (value: object) => Object.entries(value).filter(([, member]) => member !== undefined);
  const left = members(a);
  const right = new Map(members(b));
  return left.length === right.size && left.every(([key, member]) => right.has(key) && sameValue(member, right.get(key)));
}

/** The fields of `values` whose value differs from `server`. */
export function changedFields<T extends object>(server: T, values: T): Set<keyof T> {
  return new Set((Object.keys(values) as (keyof T)[]).filter((key) => !sameValue(server[key], values[key])));
}

/**
 * A form that edits what the server holds. Fields the operator has not changed follow the server as it refetches,
 * and edits survive the refetch. `changed` names the fields whose value differs from the server: what a PATCH
 * carries and what the discard guard protects. react-hook-form's own dirty state follows touched fields and misses
 * a field-array removal, so nothing here reads it. `incoming` is on while the server changed under an edit.
 */
export function useEditForm<TInput extends FieldValues, TOutput>(server: TInput, resolver: Resolver<TInput, unknown, TOutput>) {
  const form = useForm<TInput, unknown, TOutput>({ resolver, values: server, resetOptions: { keepDirtyValues: true } });
  const values = form.watch();
  const [seen, setSeen] = useState(server);
  const [incoming, setIncoming] = useState(false);
  if (!sameValue(seen, server)) {
    setSeen(server);
    setIncoming(changedFields(seen, values).size > 0);
  }
  const changed = changedFields(server, values);
  return { form, changed, incoming: incoming && changed.size > 0 };
}
