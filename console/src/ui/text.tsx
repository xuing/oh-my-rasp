import { Check, Copy } from "lucide-react";
import { useEffect, useState, type ReactNode } from "react";
import { useI18n } from "@/i18n";
import { cn } from "@/lib/cn";
import { Button } from "./button";
import { Tooltip } from "./controls";

/** Copies `value`; `name` says what it is, so a screen reader can tell two copy buttons apart. */
export function CopyButton({ value, name, className }: { value: string; name: string; className?: string }) {
  const { t } = useI18n();
  const [copied, setCopied] = useState(false);
  useEffect(() => {
    if (!copied) return;
    const timer = setTimeout(() => setCopied(false), 1500);
    return () => clearTimeout(timer);
  }, [copied]);
  return (
    <Tooltip content={copied ? t.common.copied : t.common.copy(name)}>
      <Button
        variant="ghost"
        size="icon-sm"
        className={cn("text-fg-subtle", className)}
        aria-label={t.common.copy(name)}
        onClick={() => void navigator.clipboard.writeText(value).then(() => setCopied(true))}
      >
        {copied ? <Check className="text-accent-text" /> : <Copy />}
      </Button>
    </Tooltip>
  );
}

/** One line, cut with an ellipsis, full text on hover. Keeps long names from widening tables. */
export function Truncate({ children, title, className }: { children: ReactNode; title?: string; className?: string }) {
  const text = title ?? (typeof children === "string" ? children : undefined);
  return (
    <Tooltip content={text}>
      <span className={cn("block min-w-0 truncate", className)}>{children}</span>
    </Tooltip>
  );
}

/** An identifier in mono, truncated at the end, with a copy button when given a `name` for the button to announce. */
export function Identifier({ value, name, className }: { value: string; name?: string; className?: string }) {
  return (
    <span className={cn("inline-flex max-w-full min-w-0 items-center gap-0.5", className)}>
      <Truncate className="font-mono text-xs text-fg-muted">{value}</Truncate>
      {name === undefined ? null : <CopyButton value={value} name={name} className="size-6 shrink-0 [&_svg]:size-3.5" />}
    </span>
  );
}

export function Kbd({ children }: { children: ReactNode }) {
  return (
    <kbd className="inline-flex h-5 min-w-5 items-center justify-center rounded border border-border-strong bg-surface-2 px-1 font-sans text-[0.6875rem] font-medium text-fg-muted">
      {children}
    </kbd>
  );
}

/** A code or payload block with a copy button; wraps long lines instead of widening the page. */
export function CodeBlock({ value, name, className }: { value: string; name: string; className?: string }) {
  return (
    <div className={cn("group relative rounded-lg border border-border bg-surface-2", className)}>
      <pre className="max-h-96 overflow-auto p-3 pr-10 font-mono text-xs leading-5 break-all whitespace-pre-wrap text-fg">{value}</pre>
      <CopyButton value={value} name={name} className="absolute top-1.5 right-1.5" />
    </div>
  );
}
