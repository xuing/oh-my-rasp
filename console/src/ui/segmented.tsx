import { ToggleGroup } from "radix-ui";
import type { ReactNode } from "react";
import { cn } from "@/lib/cn";

type Option<V extends string> = { value: V; label: ReactNode; count?: number | undefined; disabled?: boolean };

/** A row of mutually exclusive choices, e.g. event type. Arrow keys move between options. */
export function Segmented<V extends string>({
  value,
  onValueChange,
  options,
  label,
  className,
  ...aria
}: {
  /** Undefined while nothing is chosen. */
  value: V | undefined;
  onValueChange: (value: V) => void;
  options: readonly Option<V>[];
  label: string;
  className?: string;
  "aria-describedby"?: string;
  "aria-invalid"?: true;
}) {
  return (
    <ToggleGroup.Root
      type="single"
      value={value ?? ""}
      aria-label={label}
      {...aria}
      onValueChange={(next) => {
        const match = options.find((option) => option.value === next);
        if (match) onValueChange(match.value);
      }}
      className={cn("inline-flex w-fit max-w-full items-center gap-0.5 overflow-x-auto rounded-lg bg-surface-3 p-0.5", className)}
    >
      {options.map((option) => (
        <ToggleGroup.Item
          key={option.value}
          value={option.value}
          disabled={option.disabled}
          className={cn(
            "inline-flex h-7 items-center gap-1.5 rounded-md px-2.5 text-sm font-medium whitespace-nowrap text-fg-muted transition-colors",
            "hover:text-fg data-[state=on]:bg-surface data-[state=on]:text-fg data-[state=on]:shadow-raise disabled:pointer-events-none disabled:opacity-50",
          )}
        >
          {option.label}
          {option.count !== undefined ? <span className="text-xs text-fg-subtle tnum">{option.count}</span> : null}
        </ToggleGroup.Item>
      ))}
    </ToggleGroup.Root>
  );
}
