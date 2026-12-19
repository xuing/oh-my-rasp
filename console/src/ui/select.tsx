import { Select as S } from "radix-ui";
import { Check, ChevronDown } from "lucide-react";
import type { ReactNode } from "react";
import { cn } from "@/lib/cn";
import type { ControlProps } from "./field";
import { popoverSurface } from "./menu";

export type SelectOption<V extends string> = { value: V; label: ReactNode; hint?: ReactNode; disabled?: boolean };

type SelectProps<V extends string> = Partial<ControlProps> & {
  value: V | undefined;
  onValueChange: (value: V) => void;
  options: readonly SelectOption<V>[];
  placeholder?: string;
  disabled?: boolean;
  className?: string;
  "aria-label"?: string;
};

/** A styled single-choice select. Options are typed, so `onValueChange` never receives a stray string. */
export function Select<V extends string>({
  value,
  onValueChange,
  options,
  placeholder,
  disabled,
  className,
  id,
  ...aria
}: SelectProps<V>) {
  const parse = (next: string) => {
    const match = options.find((option) => option.value === next);
    if (match) onValueChange(match.value);
  };
  return (
    <S.Root value={value ?? ""} onValueChange={parse} disabled={disabled}>
      <S.Trigger
        id={id}
        {...aria}
        className={cn(
          "inline-flex h-8 w-full min-w-0 items-center justify-between gap-2 rounded-md border border-border-strong bg-surface px-2.5",
          "text-left text-sm shadow-raise transition-colors hover:border-fg-subtle/60 focus-visible:border-ring focus-visible:ring-2",
          "focus-visible:ring-ring/30 focus-visible:outline-none disabled:opacity-50 data-[placeholder]:text-fg-subtle",
          "aria-invalid:border-danger",
          className,
        )}
      >
        <span className="truncate">
          <S.Value placeholder={placeholder} />
        </span>
        <S.Icon>
          <ChevronDown className="size-4 text-fg-subtle" />
        </S.Icon>
      </S.Trigger>
      <S.Portal>
        <S.Content
          position="popper"
          sideOffset={6}
          className={cn(popoverSurface, "max-h-80 w-(--radix-select-trigger-width) min-w-44")}
        >
          <S.Viewport>
            {options.map((option) => (
              <S.Item
                key={option.value}
                value={option.value}
                disabled={option.disabled}
                className="relative flex min-h-8 cursor-default items-center rounded-md py-1.5 pr-8 pl-2 outline-none select-none data-[disabled]:opacity-50 data-[highlighted]:bg-surface-2"
              >
                <div className="grid">
                  <S.ItemText>{option.label}</S.ItemText>
                  {option.hint ? <span className="text-xs text-fg-subtle">{option.hint}</span> : null}
                </div>
                <S.ItemIndicator className="absolute right-2">
                  <Check className="size-4" />
                </S.ItemIndicator>
              </S.Item>
            ))}
          </S.Viewport>
        </S.Content>
      </S.Portal>
    </S.Root>
  );
}
