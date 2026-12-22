import { Command as C, useCommandState } from "cmdk";
import { Search } from "lucide-react";
import type { ComponentProps } from "react";
import { useI18n } from "@/i18n";
import { cn } from "@/lib/cn";

/** A filterable list (cmdk) styled like the menus: used by the application switcher and the command menu. */
export function Command({ className, ...props }: ComponentProps<typeof C>) {
  return <C className={cn("flex flex-col overflow-hidden text-sm", className)} {...props} />;
}

export function CommandInput({ className, ...props }: ComponentProps<typeof C.Input>) {
  return (
    <div className="flex items-center gap-2 border-b px-3">
      <Search className="size-4 shrink-0 text-fg-subtle" aria-hidden />
      <C.Input className={cn("h-10 w-full min-w-0 bg-transparent text-sm outline-none placeholder:text-fg-subtle", className)} {...props} />
    </div>
  );
}

export function CommandList({ className, ...props }: ComponentProps<typeof C.List>) {
  const { t } = useI18n();
  return <C.List label={t.shell.results} className={cn("max-h-80 scroll-py-1 overflow-y-auto overscroll-contain p-1", className)} {...props} />;
}

export function CommandEmpty(props: ComponentProps<typeof C.Empty>) {
  return <C.Empty className="px-3 py-6 text-center text-fg-muted" {...props} />;
}

export function CommandGroup({ className, ...props }: ComponentProps<typeof C.Group>) {
  return (
    <C.Group
      className={cn(
        "[&_[cmdk-group-heading]]:px-2 [&_[cmdk-group-heading]]:pt-2 [&_[cmdk-group-heading]]:pb-1",
        "[&_[cmdk-group-heading]]:text-xs [&_[cmdk-group-heading]]:font-medium [&_[cmdk-group-heading]]:text-fg-subtle",
        className,
      )}
      {...props}
    />
  );
}

export function CommandItem({ className, ...props }: ComponentProps<typeof C.Item>) {
  return (
    <C.Item
      className={cn(
        "flex h-9 cursor-default items-center gap-2.5 rounded-md px-2 text-fg outline-none select-none",
        "data-[disabled=true]:opacity-50 data-[selected=true]:bg-surface-2 [&_svg]:size-4 [&_svg]:shrink-0 [&_svg]:text-fg-muted",
        className,
      )}
      {...props}
    />
  );
}

/** A line between groups while nothing is searched. Only drawn: a list box may hold options and groups, not a separator. */
export function CommandSeparator() {
  const searching = useCommandState((state) => state.search !== "");
  return searching ? null : <div aria-hidden className="-mx-1 my-1 h-px bg-border" />;
}
