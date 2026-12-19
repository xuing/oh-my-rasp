import { Check, ChevronDown, X } from "lucide-react";
import { useState } from "react";
import { useI18n } from "@/i18n";
import { cn } from "@/lib/cn";
import { Button } from "./button";
import { Command, CommandEmpty, CommandGroup, CommandInput, CommandItem, CommandList, CommandSeparator } from "./command";
import { Popover, PopoverContent, PopoverTrigger } from "./popover";

export type FacetOption<V extends string> = { value: V; label: string; count?: number };

/** A multi-select filter whose options show how many results each would match. No selection means no filter. */
export function FacetFilter<V extends string>({
  label,
  options,
  selected,
  onChange,
  searchable = false,
}: {
  label: string;
  options: readonly FacetOption<V>[];
  selected: readonly V[];
  onChange: (next: V[]) => void;
  searchable?: boolean;
}) {
  const { t, fmt } = useI18n();
  const [open, setOpen] = useState(false);
  const chosen = new Set(selected);
  const toggle = (value: V) => onChange(options.map((option) => option.value).filter((v) => (v === value ? !chosen.has(v) : chosen.has(v))));
  const summary =
    selected.length === 0 ? null : selected.length === 1 ? options.find((option) => option.value === selected[0])?.label : fmt.number(selected.length);

  return (
    <Popover open={open} onOpenChange={setOpen}>
      <PopoverTrigger asChild>
        <Button className={cn("border-dashed", selected.length > 0 && "border-solid border-accent/50 bg-accent-soft/40")}>
          {label}
          {summary ? <span className="max-w-32 truncate font-medium text-accent-text">{summary}</span> : null}
          <ChevronDown className="text-fg-subtle" />
        </Button>
      </PopoverTrigger>
      <PopoverContent className="w-60 p-0">
        <Command>
          {searchable ? <CommandInput placeholder={label} /> : null}
          <CommandList>
            <CommandEmpty>{t.shell.noResults}</CommandEmpty>
            <CommandGroup>
              {options.map((option) => (
                <CommandItem key={option.value} value={`${option.label} ${option.value}`} onSelect={() => toggle(option.value)}>
                  <span
                    aria-hidden
                    className={cn(
                      "grid size-4 shrink-0 place-items-center rounded-[4px] border border-border-strong",
                      chosen.has(option.value) && "border-accent bg-accent text-accent-fg",
                    )}
                  >
                    {chosen.has(option.value) ? <Check className="size-3!" /> : null}
                  </span>
                  <span className="min-w-0 flex-1 truncate">{option.label}</span>
                  {option.count !== undefined ? <span className="text-xs text-fg-subtle tnum">{fmt.compact(option.count)}</span> : null}
                </CommandItem>
              ))}
            </CommandGroup>
            {selected.length > 0 ? (
              <>
                <CommandSeparator />
                <CommandGroup>
                  <CommandItem value="clear-filter" onSelect={() => onChange([])} className="justify-center text-fg-muted">
                    {t.common.clearFilters}
                  </CommandItem>
                </CommandGroup>
              </>
            ) : null}
          </CommandList>
        </Command>
      </PopoverContent>
    </Popover>
  );
}

/** A filter set elsewhere (a link from another page), shown with its value and a way to drop it. */
export function FilterChip({ label, value, onRemove }: { label: string; value: string; onRemove: () => void }) {
  const { t } = useI18n();
  return (
    <span className="flex h-8 items-center gap-1.5 rounded-md border border-accent/50 bg-accent-soft/40 pr-1 pl-2.5 text-sm">
      <span className="text-fg-muted">{label}</span>
      <code className="max-w-48 truncate font-mono text-[13px] font-medium text-accent-text">{value}</code>
      <Button variant="ghost" size="icon-sm" className="size-6" aria-label={`${t.common.remove}: ${label}`} onClick={onRemove}>
        <X />
      </Button>
    </span>
  );
}
