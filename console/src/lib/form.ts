import { type BaseSyntheticEvent, useLayoutEffect, useRef, useState } from "react";
import { type DefaultValues, type FieldValues, get, type Path, type Resolver, useForm, type UseFormSetError } from "react-hook-form";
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
 * Moves a draft onto a new server snapshot. Fields the operator has not edited since `base` take the server's value;
 * edited fields keep the draft's, a list as one value. `clashes` are the edited fields the server also changed, so
 * saving would overwrite someone else's change; a field stays one (`previous`) until its edit is gone.
 */
export function rebase<T extends object>(base: T, server: T, draft: T, previous: ReadonlySet<keyof T> = new Set()) {
  const edited = changedFields(base, draft);
  const next = { ...server };
  for (const key of edited) next[key] = draft[key];
  const clashes: ReadonlySet<keyof T> = new Set(
    [...edited].filter((key) => !sameValue(next[key], server[key]) && (previous.has(key) || !sameValue(server[key], base[key]))),
  );
  return { draft: next, clashes };
}

/**
 * A form that edits what the server holds. The draft keeps the server snapshot it is based on: when the server changes,
 * each field the operator has not edited takes the new value and each edited field keeps the edit (a list is one
 * value, so a removed condition stays removed). `changed` names the edited fields: what a PATCH carries and what the
 * discard guard protects. `incoming` is on while the server changed a field the operator has edited, so saving would
 * overwrite someone else's change. Submit through `submit`, which hands the handler the fields edited at that moment,
 * and call `saved` in the write's onSuccess: the submitted values become the base before the refetch lands, so only
 * what was typed after submitting is still an edit, and a later change on the server to a field just saved is taken,
 * not overwritten. react-hook-form's own dirty state follows touched fields and misses a list removal, so nothing here
 * reads it.
 */
export function useEditForm<TInput extends FieldValues, TOutput>(server: TInput, resolver: Resolver<TInput, unknown, TOutput>) {
  const form = useForm<TInput, unknown, TOutput>({ resolver, defaultValues: server as DefaultValues<TInput> });
  const values = form.watch();
  // `seen` is the server snapshot last reconciled; `base` is what the draft is measured against, which runs ahead of
  // `seen` between a write's success and its refetch.
  const [sync, setSync] = useState({ seen: server, base: server });
  const [clashes, setClashes] = useState<ReadonlySet<keyof TInput>>(new Set());
  const submitted = useRef<Partial<TInput> | null>(null);
  // Before paint, so no frame shows a draft measured against a server it has not been reconciled with.
  useLayoutEffect(() => {
    if (sameValue(sync.seen, server)) return;
    const moved = rebase(sync.base, server, form.getValues(), clashes);
    form.reset(moved.draft, { keepErrors: true, keepTouched: true, keepIsSubmitted: true, keepSubmitCount: true });
    setSync({ seen: server, base: server });
    setClashes(moved.clashes);
  }, [form, server, sync, clashes]);
  const changed = changedFields(sync.base, values);
  const submit =
    (onValid: (output: TOutput, edits: ReadonlySet<keyof TInput>) => unknown) =>
    (event?: BaseSyntheticEvent): Promise<void> => {
      const draft = form.getValues();
      const edits = changedFields(sync.base, draft);
      return form.handleSubmit(async (output) => {
        submitted.current = Object.fromEntries([...edits].map((key) => [key, draft[key]])) as Partial<TInput>;
        await onValid(output, edits);
      })(event);
    };
  const saved = () => {
    const acknowledged = submitted.current;
    submitted.current = null;
    if (acknowledged) setSync((previous) => ({ ...previous, base: { ...previous.base, ...acknowledged } }));
  };
  const discard = () => form.reset(sync.base, { keepDefaultValues: true });
  return { form, changed, incoming: [...clashes].some((key) => changed.has(key)), submit, saved, discard };
}
