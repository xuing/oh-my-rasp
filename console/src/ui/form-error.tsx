import type { FieldErrors } from "react-hook-form";
import { cn } from "@/lib/cn";
import { Notice } from "./states";

/** The refusal applyFieldErrors could not place on a field: a notice in dialogs, a line of text in sheet footers. */
export function FormError({ errors, inline, className }: { errors: FieldErrors; inline?: boolean; className?: string }) {
  const message = errors.root?.server?.message;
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
