import { useId, type ReactNode } from "react";
import { useI18n } from "@/i18n";
import { cn } from "@/lib/cn";

export type ControlProps = {
  id: string;
  "aria-describedby"?: string;
  "aria-invalid"?: true;
};

type FieldProps = {
  label: ReactNode;
  hint?: ReactNode;
  error?: string | undefined;
  /** Said beside the label of every field that may be left empty. */
  optional?: boolean;
  /** The label is for screen readers: a heading or the row it sits in already says it. */
  hideLabel?: boolean;
  /** Shown after the label, e.g. "Inherited from application". */
  aside?: ReactNode;
  className?: string;
  children: (control: ControlProps) => ReactNode;
};

/**
 * Label, control, hint and error with the ids wired once: the control gets
 * aria-describedby for the error and then the hint, and aria-invalid when there
 * is an error. An error does not hide the hint: the error says what is wrong,
 * the hint what would be right.
 */
export function Field({ label, hint, error, optional = false, hideLabel = false, aside, className, children }: FieldProps) {
  const { t } = useI18n();
  const id = useId();
  const hintId = hint ? `${id}-hint` : undefined;
  const errorId = error ? `${id}-error` : undefined;
  const describedBy = [errorId, hintId].filter(Boolean).join(" ") || undefined;
  return (
    <div className={cn("grid gap-1.5", className)}>
      <div className={hideLabel ? "sr-only" : "flex min-h-5 items-baseline justify-between gap-3"}>
        <label htmlFor={id} className="text-sm font-medium text-fg">
          {label}
          {optional ? <span className="ml-1.5 text-xs font-normal text-fg-subtle">{t.common.optional}</span> : null}
        </label>
        {aside ? <div className="text-xs text-fg-subtle">{aside}</div> : null}
      </div>
      {children({ id, "aria-describedby": describedBy, "aria-invalid": error ? true : undefined })}
      {errorId ? <FieldProblem id={errorId} error={{ message: error }} /> : null}
      {hint ? (
        <p id={hintId} className="text-xs text-fg-subtle">
          {hint}
        </p>
      ) : null}
    </div>
  );
}

/**
 * A field's error where the control is not a single labelled input (a radio group, a row of selects): give the
 * controls `aria-describedby={id}` so the message is read with them.
 */
export function FieldProblem({ id, error }: { id: string; error: { message?: string } | undefined }) {
  return error?.message ? (
    <p id={id} className="text-xs text-danger-text">
      {error.message}
    </p>
  ) : null;
}

/**
 * Errors of a row of controls labelled one by one (a condition: field, operator, value): `describe(part)` gives a
 * control its aria props, and <RowProblems> lists the messages under the row, each read with its own control.
 */
export function rowProblems<P extends string>(id: string, errors: Partial<Record<P, { message?: string } | undefined>> | undefined, parts: readonly P[]) {
  const shown = parts.flatMap((part) => {
    const message = errors?.[part]?.message;
    return message ? [{ id: `${id}-${part}`, message }] : [];
  });
  const describe = (part: P) => (errors?.[part]?.message ? { "aria-invalid": true as const, "aria-describedby": `${id}-${part}` } : {});
  return { shown, describe };
}

export function RowProblems({ shown, className }: { shown: readonly { id: string; message: string }[]; className?: string }) {
  return shown.map((problem) => (
    <p key={problem.id} id={problem.id} className={cn("text-xs text-danger-text", className)}>
      {problem.message}
    </p>
  ));
}
