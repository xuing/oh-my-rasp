import { useEffect } from "react";
import type { FieldValues, UseFormReturn } from "react-hook-form";
import { cn } from "@/lib/cn";
import { Notice } from "./states";

/**
 * The refusal applyFieldErrors could not place on a field: a notice in dialogs, a line of text in sheet footers. It
 * answers the values that were sent, so the operator's next edit clears it, the way a field's own error clears once
 * the field changes. A reset (a refetch landing) names no field and leaves it, so a conflict stays explained.
 */
export function FormError<T extends FieldValues>({
  form,
  inline,
  className,
}: {
  form: Pick<UseFormReturn<T, unknown, unknown>, "formState" | "subscribe" | "clearErrors">;
  inline?: boolean;
  className?: string;
}) {
  const message = form.formState.errors.root?.server?.message;
  const { subscribe, clearErrors } = form;
  useEffect(() => {
    if (!message) return;
    return subscribe({ formState: { values: true }, callback: ({ name }) => name !== undefined && clearErrors("root.server") });
  }, [message, subscribe, clearErrors]);
  if (!message) return null;
  if (inline)
    return (
      <span role="alert" className={cn("text-sm text-danger-text", className)}>
        {message}
      </span>
    );
  return (
    <Notice tone="danger" className={className}>
      {message}
    </Notice>
  );
}
