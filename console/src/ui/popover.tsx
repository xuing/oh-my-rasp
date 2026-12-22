import { Popover as P } from "radix-ui";
import type { ComponentProps } from "react";
import { cn } from "@/lib/cn";
import { Command } from "./command";
import { popoverSurface } from "./menu";

export const Popover = P.Root;
export const PopoverTrigger = P.Trigger;

/**
 * A filterable list that opens from its trigger. `label` says what is chosen there: it names the panel and its search
 * field. It closes without an animation: a list still fading out would reopen with the last search in its field.
 */
export function PopoverCommand({ label, className, ...props }: ComponentProps<typeof Command> & { label: string }) {
  return (
    <P.Portal>
      <P.Content align="start" sideOffset={6} aria-label={label} className={cn(popoverSurface, "p-0", className)}>
        <Command label={label} {...props} />
      </P.Content>
    </P.Portal>
  );
}
