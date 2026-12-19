import type { ComponentProps } from "react";
import { cn } from "@/lib/cn";

const control =
  "w-full min-w-0 rounded-md border border-border-strong bg-surface text-sm text-fg shadow-raise transition-colors " +
  "placeholder:text-fg-subtle hover:border-fg-subtle/60 focus-visible:border-ring focus-visible:outline-none " +
  "focus-visible:ring-2 focus-visible:ring-ring/30 disabled:cursor-not-allowed disabled:opacity-50 " +
  "aria-invalid:border-danger aria-invalid:focus-visible:ring-danger/25";

export function Input({ className, type = "text", ...props }: ComponentProps<"input">) {
  return <input type={type} className={cn(control, "h-8 px-2.5", className)} {...props} />;
}

export function Textarea({ className, ...props }: ComponentProps<"textarea">) {
  return <textarea className={cn(control, "min-h-20 px-2.5 py-2 leading-5", className)} {...props} />;
}
