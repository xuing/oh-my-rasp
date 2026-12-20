import { type BaseSyntheticEvent, useLayoutEffect, useRef, useState } from "react";
import { type DefaultValues, type FieldValues, type Path, type Resolver, useForm, type UseFormSetError } from "react-hook-form";
import { ApiError, type ErrorOverrides, errorMessage, fieldMessage } from "@/api/errors";
import type { Catalog } from "@/i18n/catalog";

/**
 * Where a form shows each server field error: the pointers its controls render, with `#` for a list index, mapped to
 * the form field whose control shows the message, each `#` filled with the pointer's indexes in turn
 * (`"/conditions/#/operator": "conditions.#.operator"`). Listing a pointer is a promise that a control renders its
 * error, so a form whose controls depend on its values lists, for those values, only what it renders; every other
 * pointer is said at the form level.
 */
export type ErrorPlaces = Readonly<Record<string, string>>;

/** Whether each list index in a form field name points at a row `values` has. */
function rowsExist(values: unknown, name: string) {
  let at = values;
  for (const segment of name.split(".")) {
    if (/^\d+$/.test(segment) && !(Array.isArray(at) && Number(segment) < at.length)) return false;
    at = typeof at === "object" && at !== null ? (at as Record<string, unknown>)[segment] : undefined;
  }
  return true;
}

/**
 * The form field that shows the error at `pointer`: the one `places` lists for it, when each list index filled into
 * it names a row of `values`. An index past the rows would put the message beside no control.
 */
export function placeOf(places: ErrorPlaces, pointer: string, values: unknown): string | undefined {
  const segments = pointer.split("/").slice(1);
  for (const [pattern, field] of Object.entries(places)) {
    const parts = pattern.split("/").slice(1);
    if (parts.length !== segments.length) continue;
    const indexes: string[] = [];
    const matches = parts.every((part, at) => {
      const segment = segments[at] ?? "";
      if (part !== "#") return part === segment;
      indexes.push(segment);
      return /^(0|[1-9]\d*)$/.test(segment);
    });
    if (!matches) continue;
    const name = field.replace(/#/g, () => indexes.shift() ?? "");
    return rowsExist(values, name) ? name : undefined;
  }
  return undefined;
}

/** A list's own error (a count, a duplicate), which the resolver files under `root` once the list has rows. */
export function listError(errors: { message?: string; root?: { message?: string } } | undefined): string | undefined {
  return errors?.root?.message ?? errors?.message;
}

/**
 * Puts each server field error beside the control `places` names for it. Whatever no control shows (a refusal without
 * fields, or a pointer the form does not list) becomes the form's root error, which <FormError> renders and the next
 * submit clears, so a refused submit always says why.
 */
export function applyFieldErrors<T extends FieldValues>(
  form: { setError: UseFormSetError<T>; getValues: () => T },
  error: unknown,
  t: Catalog,
  places: ErrorPlaces,
  overrides?: ErrorOverrides,
) {
  const problems = error instanceof ApiError ? error.fields : [];
  let unplaced = problems.length === 0;
  const values = form.getValues();
  for (const problem of problems) {
    const name = placeOf(places, problem.path, values);
    if (name) form.setError(name as Path<T>, { type: "server", message: fieldMessage(t, problem) }, { shouldFocus: true });
    else unplaced = true;
  }
  if (unplaced) form.setError("root.server", { type: "server", message: errorMessage(error, t, overrides) });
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
 * Where a draft stands against the server: `seen` is the snapshot last taken in and `at` when it was fetched; `base` is
 * what the draft is measured against, which runs ahead of `seen` between a save's success and its refetch; `revision`
 * is the server's revision of `base`, the one a save says it was made against; `clashes` are edited fields the server
 * also changed.
 */
/** A resource's revision: a number, or for settings composed from several scopes, an opaque string. */
export type Revision = number | string;

export type EditSync<T, R extends Revision = number> = { seen: T; at: number; base: T; revision: R; clashes: ReadonlySet<keyof T> };

export const startSync = <T, R extends Revision = number>(server: T, at: number, revision: R): EditSync<T, R> => ({
  seen: server,
  at,
  base: server,
  revision,
  clashes: new Set(),
});

/**
 * Takes a server snapshot fetched at `at` in. A value other than the one last seen, or any fetch newer than it, is the
 * server's word: after a save, a refetch that answers with the old value means someone restored it, not that nothing
 * changed. The draft is then measured against that snapshot, at its revision. Null when the snapshot is the one
 * already taken in.
 */
export function reconcile<T extends object, R extends Revision>(sync: EditSync<T, R>, server: T, at: number, revision: R, draft: T) {
  if (at === sync.at && sameValue(sync.seen, server)) return null;
  const moved = rebase(sync.base, server, draft, sync.clashes);
  return { sync: { seen: server, at, base: server, revision, clashes: moved.clashes }, draft: moved.draft };
}

/**
 * A save succeeded: what it carried becomes the base, at the revision the server answered with, so only what was typed
 * after submitting is still an edit and the next save is made against the revision this one produced.
 */
export function acknowledge<T extends object, R extends Revision>(sync: EditSync<T, R>, submitted: Partial<T>, revision: R): EditSync<T, R> {
  return { ...sync, base: { ...sync.base, ...submitted }, revision };
}

/**
 * A form that edits what the server holds, read at `fetchedAt` (the query's dataUpdatedAt; 0 for a form that creates)
 * and at `revision` (the resource's; 0 for a form that creates). The submit handler receives the revision the edits
 * were made against, the `expected_revision` a save sends: a save the server refuses as stale refetches, and the
 * latest lands here like any refetch, so the fields someone else also changed show as `incoming` and the next save is
 * made against what the person has now seen.
 * When the server changes, each field the operator has not edited takes the new value and each edited field keeps
 * the edit (a list is one value, so a removed condition stays removed). `changed` names the edited fields: what a
 * PATCH carries and what the discard guard protects. `incoming` is on while the server changed a field the operator
 * has edited, so saving would overwrite someone else's change. Submit through `submit`, which hands the handler the
 * fields edited at that moment, and call `saved` in the write's onSuccess: the submitted values become the base before
 * the refetch lands, so only what was typed after submitting is still an edit, and the refetch decides the rest, even
 * when it answers with what was there before the save. react-hook-form's own dirty state follows touched fields and
 * misses a list removal, so nothing here reads it.
 */
export function useEditForm<TInput extends FieldValues, TOutput, TRevision extends Revision = number>(
  server: TInput,
  resolver: Resolver<TInput, unknown, TOutput>,
  fetchedAt: number,
  revision: TRevision = 0 as TRevision,
) {
  const form = useForm<TInput, unknown, TOutput>({ resolver, defaultValues: server as DefaultValues<TInput> });
  const values = form.watch();
  const [sync, setSync] = useState(() => startSync(server, fetchedAt, revision));
  const submitted = useRef<Partial<TInput> | null>(null);
  // Before paint, so no frame shows a draft measured against a server it has not been reconciled with. A newer fetch
  // that moves nothing leaves the inputs untouched, so a background refresh never disturbs typing.
  useLayoutEffect(() => {
    const draft = form.getValues();
    const next = reconcile(sync, server, fetchedAt, revision, draft);
    if (!next) return;
    if (!sameValue(next.draft, draft)) form.reset(next.draft, { keepErrors: true, keepTouched: true, keepIsSubmitted: true, keepSubmitCount: true });
    setSync(next.sync);
  }, [form, server, fetchedAt, revision, sync]);
  const changed = changedFields(sync.base, values);
  const submit =
    (onValid: (output: TOutput, edits: ReadonlySet<keyof TInput>, revision: TRevision) => unknown) =>
    (event?: BaseSyntheticEvent): Promise<void> => {
      const draft = form.getValues();
      const edits = changedFields(sync.base, draft);
      return form.handleSubmit(async (output) => {
        submitted.current = Object.fromEntries([...edits].map((key) => [key, draft[key]])) as Partial<TInput>;
        await onValid(output, edits, sync.revision);
      })(event);
    };
  /** Call in the write's onSuccess with what it answered; a write that creates answers with no revision to keep. */
  const saved = (answer?: { revision: TRevision }) => {
    const acknowledged = submitted.current;
    submitted.current = null;
    if (acknowledged) setSync((previous) => acknowledge(previous, acknowledged, answer?.revision ?? previous.revision));
  };
  const discard = () => form.reset(sync.base, { keepDefaultValues: true });
  return { form, changed, incoming: [...sync.clashes].some((key) => changed.has(key)), submit, saved, discard };
}
