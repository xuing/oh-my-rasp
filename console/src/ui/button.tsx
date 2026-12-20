import { Slot } from "radix-ui";
import type { ComponentProps } from "react";
import { cn } from "@/lib/cn";
import { Tooltip } from "./controls";
import { Spinner } from "./spinner";

const variants = {
  primary: "bg-accent text-accent-fg hover:bg-accent-hover shadow-raise",
  secondary: "border border-border-strong bg-surface text-fg hover:bg-surface-2 shadow-raise",
  ghost: "text-fg-muted hover:bg-surface-2 hover:text-fg",
  danger: "bg-danger-solid text-white hover:bg-danger-solid/90 shadow-raise",
  "danger-ghost": "text-danger-text hover:bg-danger/10",
} as const;

const sizes = {
  sm: "h-7 gap-1.5 rounded-md px-2.5 text-xs",
  md: "h-8 gap-2 rounded-md px-3 text-sm",
  lg: "h-10 gap-2 rounded-lg px-4 text-sm",
  icon: "size-8 rounded-md",
  "icon-sm": "size-7 rounded-md",
} as const;

export type ButtonProps = ComponentProps<"button"> & {
  variant?: keyof typeof variants;
  size?: keyof typeof sizes;
  /** Shows a spinner and blocks clicks; use for in-flight mutations so nothing submits twice. */
  pending?: boolean;
  asChild?: boolean;
};

export function Button({
  variant = "secondary",
  size = "md",
  pending = false,
  asChild = false,
  disabled,
  className,
  children,
  type = "button",
  ...props
}: ButtonProps) {
  const classes = cn(
    "inline-flex shrink-0 items-center justify-center font-medium whitespace-nowrap transition-colors select-none",
    "disabled:pointer-events-none disabled:opacity-50 [&_svg]:size-4 [&_svg]:shrink-0",
    variants[variant],
    sizes[size],
    className,
  );
  if (asChild) {
    return (
      <Slot.Root className={classes} {...props}>
        {children}
      </Slot.Root>
    );
  }
  return (
    <button type={type} className={classes} disabled={disabled || pending} aria-busy={pending || undefined} {...props}>
      {pending ? <Spinner /> : null}
      {children}
    </button>
  );
}

/**
 * A button that shows only an icon. `label` is both its accessible name and the tooltip a pointer or keyboard user
 * sees, so the two never disagree and neither is left out.
 */
export function IconButton({
  label,
  size = "icon-sm",
  variant = "ghost",
  ...props
}: Omit<ButtonProps, "aria-label" | "size" | "asChild"> & { label: string; size?: "icon" | "icon-sm" }) {
  return (
    <Tooltip content={label}>
      <Button size={size} variant={variant} aria-label={label} {...props} />
    </Tooltip>
  );
}
