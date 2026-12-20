import { Search } from "lucide-react";
import { cn } from "@/lib/cn";
import { useDebouncedText } from "@/lib/use-debounced";
import { Input } from "./input";

/**
 * A search field that commits after typing pauses, so each keystroke does not become a request or a history entry, and
 * at once when the person leaves the field or presses Enter, so what they do next sees what they typed.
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
    <div className={cn("relative w-full sm:w-72", className)}>
      <Search className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-fg-subtle" />
      <Input
        type="search"
        value={text}
        onChange={(event) => setText(event.target.value)}
        onBlur={flush}
        onKeyDown={(event) => event.key === "Enter" && flush()}
        placeholder={placeholder}
        aria-label={label}
        className="pl-8"
      />
    </div>
  );
}
