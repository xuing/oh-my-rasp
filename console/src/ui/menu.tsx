import { DropdownMenu as M } from "radix-ui";
import { Check } from "lucide-react";
import type { ComponentProps, ReactNode } from "react";
import { cn } from "@/lib/cn";

export const Menu = M.Root;
export const MenuTrigger = M.Trigger;
export const MenuGroup = M.Group;
export const MenuRadioGroup = M.RadioGroup;

export const popoverSurface =
  "z-50 min-w-44 overflow-hidden rounded-lg border border-border bg-surface p-1 text-sm shadow-pop " +
  "data-[state=open]:animate-in data-[state=open]:fade-in-0 data-[state=open]:zoom-in-98";

const menuSurface =
  popoverSurface + " data-[state=closed]:pointer-events-none data-[state=closed]:animate-out data-[state=closed]:fade-out-0 data-[state=closed]:zoom-out-98";

export function MenuContent({ className, align = "end", sideOffset = 6, ...props }: ComponentProps<typeof M.Content>) {
  return (
    <M.Portal>
      <M.Content align={align} sideOffset={sideOffset} className={cn(menuSurface, className)} {...props} />
    </M.Portal>
  );
}

const item =
  "relative flex min-h-8 cursor-default items-center gap-2 rounded-md px-2 py-1 text-fg outline-none select-none " +
  "data-[disabled]:pointer-events-none data-[disabled]:opacity-50 data-[highlighted]:bg-surface-2 [&_svg]:size-4 [&_svg]:text-fg-muted";

export function MenuItem({ className, tone, ...props }: ComponentProps<typeof M.Item> & { tone?: "danger" }) {
  return <M.Item className={cn(item, tone === "danger" && "text-danger-text [&_svg]:text-danger-text", className)} {...props} />;
}

export function MenuRadioItem({ className, children, ...props }: ComponentProps<typeof M.RadioItem>) {
  return (
    <M.RadioItem className={cn(item, "pr-8", className)} {...props}>
      {children}
      <M.ItemIndicator className="absolute right-2">
        <Check />
      </M.ItemIndicator>
    </M.RadioItem>
  );
}

export function MenuLabel({ children }: { children: ReactNode }) {
  return <M.Label className="px-2 pt-1.5 pb-1 text-xs font-medium text-fg-subtle">{children}</M.Label>;
}

export function MenuSeparator() {
  return <M.Separator className="-mx-1 my-1 h-px bg-border" />;
}

export const MenuSub = M.Sub;

export function MenuSubTrigger({ className, ...props }: ComponentProps<typeof M.SubTrigger>) {
  return <M.SubTrigger className={cn(item, "data-[state=open]:bg-surface-2", className)} {...props} />;
}

export function MenuSubContent({ className, ...props }: ComponentProps<typeof M.SubContent>) {
  return (
    <M.Portal>
      <M.SubContent sideOffset={6} className={cn(menuSurface, className)} {...props} />
    </M.Portal>
  );
}
