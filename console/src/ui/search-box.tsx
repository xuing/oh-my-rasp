import { Search } from "lucide-react";
import { cn } from "@/lib/cn";
import { useDebouncedText } from "@/lib/use-debounced";
import { Input } from "./input";

/**
 * A search field that commits after typing pauses, so each keystroke does not become a request or a history entry, and
 * at once on Enter or on leaving the field, so a button pressed next (Export) works on what was typed. Not when leaving by
 * a link: that would start a second navigation, built from the address before the link's, that lands after it and drops
 * what the link set.
 */
export function SearchBox({
  value,
  onCommit,
  label,
  placeholder = label,
  className,
}: {
  value: string;
  onCommit: (next: string) => void;
  /** What the field searches; its accessible name. */
  label: string;
  placeholder?: string;
  className?: string;
}) {
  const [text, setText, flush] = useDebouncedText(value, onCommit);
  return (
    <div className={cn("relative w-full sm:w-80", className)}>
      <Search className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-fg-subtle" />
      <Input
        type="search"
        value={text}
        onChange={(event) => setText(event.target.value)}
        onKeyDown={(event) => event.key === "Enter" && flush()}
        onBlur={(event) => !event.relatedTarget?.closest("a") && flush()}
        placeholder={placeholder}
        aria-label={label}
        className="pl-8"
      />
    </div>
  );
}
