import { Search } from "lucide-react";
import { useI18n } from "@/i18n";
import { cn } from "@/lib/cn";
import { useDebouncedText } from "@/lib/use-debounced";
import { Input } from "./input";

/** A search field that commits after typing pauses, so each keystroke does not become a request or a history entry. */
export function SearchBox({
  value,
  onCommit,
  placeholder,
  className,
}: {
  value: string;
  onCommit: (next: string) => void;
  placeholder: string;
  className?: string;
}) {
  const { t } = useI18n();
  const [text, setText] = useDebouncedText(value, onCommit);
  return (
    <div className={cn("relative w-full sm:w-72", className)}>
      <Search className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-fg-subtle" />
      <Input
        type="search"
        value={text}
        onChange={(event) => setText(event.target.value)}
        placeholder={placeholder}
        aria-label={t.common.search}
        className="pl-8"
      />
    </div>
  );
}
