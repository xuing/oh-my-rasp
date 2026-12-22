import { Check, ChevronDown, X } from "lucide-react";
import { useState } from "react";
import { useI18n } from "@/i18n";
import { cn } from "@/lib/cn";
import { Button, IconButton } from "./button";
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

/**
 * A one-value filter. A long list can be searched: with `onSearch` by the server (one too long to load, such as a
 * fleet's instances), without it among the loaded options. `chosenLabel` names the value while it is not
 * among the options, so a filter from a link still reads as a name.
 */
export function PickFilter<V extends string>({
  label,
  options,
  value,
  chosenLabel,
  onChange,
  onSearch,
}: {
  label: string;
  options: readonly FacetOption<V>[];
  value: V | undefined;
  chosenLabel?: string;
  onChange: (next: V | undefined) => void;
  onSearch?: (term: string) => void;
}) {
  const { t, fmt } = useI18n();
  const [open, setOpen] = useState(false);
  // Every way of closing forgets the search term, so the picker reopens on the full list, not the last search's.
  const toggle = (next: boolean) => {
    setOpen(next);
    if (!next) onSearch?.("");
  };
  const pick = (next: V | undefined) => {
    toggle(false);
    onChange(next);
  };
  const summary = value === undefined ? null : (options.find((option) => option.value === value)?.label ?? chosenLabel ?? value);

  return (
    <Popover open={open} onOpenChange={toggle}>
      <PopoverTrigger asChild>
        <Button className={cn("border-dashed", value !== undefined && "border-solid border-accent/50 bg-accent-soft/40")}>
          {label}
          {summary ? <span className="max-w-40 truncate font-medium text-accent-text">{summary}</span> : null}
          <ChevronDown className="text-fg-subtle" />
        </Button>
      </PopoverTrigger>
      <PopoverContent className="w-72 p-0">
        <Command shouldFilter={onSearch === undefined}>
          {onSearch || options.length > 8 ? <CommandInput placeholder={label} onValueChange={onSearch} /> : null}
          <CommandList>
            <CommandEmpty>{t.shell.noResults}</CommandEmpty>
            <CommandGroup>
              {options.map((option) => (
                <CommandItem key={option.value} value={`${option.label} ${option.value}`} onSelect={() => pick(option.value)}>
                  <span className="min-w-0 flex-1 truncate">{option.label}</span>
                  {option.count !== undefined ? <span className="text-xs text-fg-subtle tnum">{fmt.compact(option.count)}</span> : null}
                  <Check className={cn("text-accent-text!", option.value === value ? "visible" : "invisible")} />
                </CommandItem>
              ))}
            </CommandGroup>
            {value !== undefined ? (
              <>
                <CommandSeparator />
                <CommandGroup>
                  <CommandItem value="clear-filter" onSelect={() => pick(undefined)} className="justify-center text-fg-muted">
                    {t.common.removeFilter(label)}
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
      <IconButton className="size-6" label={t.common.removeFilter(label)} onClick={onRemove}>
        <X />
      </IconButton>
    </span>
  );
}
