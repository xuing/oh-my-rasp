import { useNavigate } from "@tanstack/react-router";
import { Boxes, Check, ChevronsUpDown, Plus } from "lucide-react";
import { useState } from "react";
import type { Application } from "@/api/gen/types.gen";
import { useApplications, useMe } from "@/api/me";
import { useI18n } from "@/i18n";
import { cn } from "@/lib/cn";
import { Command, CommandEmpty, CommandGroup, CommandInput, CommandItem, CommandList, CommandSeparator } from "@/ui/command";
import { Popover, PopoverContent, PopoverTrigger } from "@/ui/popover";
import { useCurrentApp, useCurrentAppPage } from "./app-scope";
import { firstAppPage } from "./nav";

export function AppMonogram({ name, className }: { name: string; className?: string }) {
  return (
    <span
      aria-hidden
      className={cn("grid size-6 shrink-0 place-items-center rounded-md bg-surface-3 text-xs font-semibold text-fg-muted uppercase", className)}
    >
      {name.trim().charAt(0) || "·"}
    </span>
  );
}

export function useSwitchApp() {
  const navigate = useNavigate();
  const entry = firstAppPage(useMe().capabilities);
  const page = useCurrentAppPage() ?? entry;
  return (app: Application) => void navigate({ to: page, params: { appId: app.id } });
}

export function AppSwitcher({ onNavigate }: { onNavigate?: (() => void) | undefined }) {
  const { t, fmt } = useI18n();
  const apps = useApplications();
  const { can } = useMe();
  const { app: current } = useCurrentApp();
  const navigate = useNavigate();
  const switchApp = useSwitchApp();
  const [open, setOpen] = useState(false);
  const close = (action: () => void) => () => {
    setOpen(false);
    onNavigate?.();
    action();
  };

  return (
    <Popover open={open} onOpenChange={setOpen}>
      <PopoverTrigger asChild>
        <button
          type="button"
          className="flex w-full items-center gap-2.5 rounded-lg border bg-surface-2/50 px-2 py-1.5 text-left transition-colors hover:bg-surface-2"
        >
          <span className="sr-only">{t.shell.switchApplication}</span>
          {current ? <AppMonogram name={current.name} /> : <Boxes className="size-4 text-fg-subtle" />}
          <span className="grid min-w-0 flex-1">
            <span className="truncate text-sm font-medium text-fg">{current?.name ?? t.shell.allApplications}</span>
            {current ? (
              <span className="truncate text-xs text-fg-subtle">{t.shell.fleetOnline(fmt.number(current.fleet.online), fmt.number(current.fleet.total))}</span>
            ) : null}
          </span>
          <ChevronsUpDown className="size-4 shrink-0 text-fg-subtle" />
        </button>
      </PopoverTrigger>
      <PopoverContent className="w-(--radix-popover-trigger-width) min-w-64">
        <Command loop>
          <CommandInput placeholder={t.shell.switchApplication} />
          <CommandList>
            <CommandEmpty>{t.shell.noResults}</CommandEmpty>
            <CommandGroup heading={t.shell.groupApplications}>
              {apps.map((app) => (
                <CommandItem key={app.id} value={`${app.name} ${app.id}`} onSelect={close(() => switchApp(app))}>
                  <AppMonogram name={app.name} className="size-5" />
                  <span className="min-w-0 flex-1 truncate">{app.name}</span>
                  <span className="text-xs text-fg-subtle tnum">
                    {fmt.number(app.fleet.online)}/{fmt.number(app.fleet.total)}
                  </span>
                  <Check className={cn("text-accent-text!", app.id === current?.id ? "visible" : "invisible")} />
                </CommandItem>
              ))}
            </CommandGroup>
            <CommandSeparator />
            <CommandGroup>
              <CommandItem value="all-applications" onSelect={close(() => void navigate({ to: "/applications" }))}>
                <Boxes />
                {t.shell.allApplications}
              </CommandItem>
              {can("applications:manage") ? (
                <CommandItem value="new-application" onSelect={close(() => void navigate({ to: "/applications", search: { create: true } }))}>
                  <Plus />
                  {t.shell.newApplication}
                </CommandItem>
              ) : null}
            </CommandGroup>
          </CommandList>
        </Command>
      </PopoverContent>
    </Popover>
  );
}
